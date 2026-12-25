# Cerberus SSH Certificate Authority — Operations Runbook

This runbook covers day-to-day operations, deployment, monitoring, and troubleshooting for the Cerberus SSH Certificate Authority.

---

## Table of Contents

1. [System Overview](#system-overview)
2. [Architecture](#architecture)
3. [Prerequisites](#prerequisites)
4. [Configuration](#configuration)
5. [Building](#building)
6. [RPM Packaging](#rpm-packaging)
7. [Deployment](#deployment)
8. [Running Locally](#running-locally)
9. [Health Checks & Monitoring](#health-checks--monitoring)
10. [Operational Procedures](#operational-procedures)
11. [Troubleshooting](#troubleshooting)
12. [Security Considerations](#security-considerations)
13. [Testing](#testing)
14. [CI/CD](#cicd)
15. [Appendix](#appendix)

---

## System Overview

Cerberus is an SSH Certificate Authority that runs inside an AWS Nitro Enclave. It consists of two services:

| Service             | Runs On       | Purpose                                                                     |
| ------------------- | ------------- | --------------------------------------------------------------------------- |
| **ssh-cert-api**    | EC2 host      | HTTPS API with Kerberos/SPNEGO authentication and authorization              |
| **ssh-cert-signer** | Nitro Enclave | Decrypts CA private key via KMS, signs SSH certificates                     |

The CA private key **never exists in plaintext outside the enclave**. The enclave has no network access — the host performs a host-mediated attested KMS Decrypt on behalf of the enclave at startup.

---

## Architecture

```
User (Kerberos) → HTTPS → [ssh-cert-api on EC2 host] → VSOCK:5000 → [ssh-cert-signer in Nitro Enclave]
                                                                              ↓
                                                                     KMS decrypt CA key
                                                                              ↓
User ← signed certificate ← [ssh-cert-api] ← VSOCK ← [ssh-cert-signer signs cert]
```

### VSOCK Channels

| Channel | CID              | Port | Direction      | Purpose                      |
| ------- | ---------------- | ---- | -------------- | ---------------------------- |
| Signing | 16 (ENCLAVE_CID) | 5000 | Host → Enclave | Key-load and signing traffic |

The host no longer listens on any VSOCK port. The old port-8000 KMS proxy channel has been removed.

### Message Protocol

Services communicate using JSON-encoded messages over VSOCK:

- **BeginKeyLoad** — Sent by the host at startup. In production (with `/dev/nsm`) the enclave generates an NSM attestation document (containing its ephemeral RSA public key) and returns it together with the KMS-encrypted CA-key ciphertext read from `CA_KEY_FILE_PATH`. In development (no `/dev/nsm`) the enclave decrypts the CA key directly and returns `Loaded=true`.
- **CompleteKeyLoad** — Sent by the host after it has called `kms:Decrypt` with the enclave's attestation document as `Recipient`. Carries the `CiphertextForRecipient` CMS envelope (CA-key plaintext encrypted to the enclave's attestation public key); the enclave decrypts it with its ephemeral private key and installs the CA signer. The ephemeral key is single-use and every `CompleteKeyLoad` needs its own preceding `BeginKeyLoad`: a failed `CompleteKeyLoad` is answered with one fixed error (`CiphertextForRecipient rejected: ...`; the cause is in the enclave log as `loadkey.complete.envelope_rejected`), and the host must restart the handshake from `BeginKeyLoad`. AWS credentials are **not** sent to the enclave — the host uses its EC2 instance role directly for the KMS call.
- **SignSshKey** — Carries a signing request (public key, principals, validity, permissions, attributes). Returns the signed certificate.

---

## Prerequisites

### EC2 Host Requirements

- **Nitro-capable EC2 instance** (e.g., `m5.xlarge`, `c5.xlarge`, or any `.metal` instance)
- **Supported OS**: Amazon Linux 2023, RHEL 9+, or Fedora
- **Nitro Enclaves enabled** on the instance (set during launch or via `modify-instance-attribute`)
- **nitro-cli** installed and configured
- **AWS IAM role** attached to the instance with KMS Decrypt permissions for the CA key
- **Kerberos keytab** for SPNEGO authentication
- **TLS certificate and key** for HTTPS

### KMS Key Policy

The EC2 instance role must have permission to call `kms:Decrypt` on the KMS key used to encrypt the CA private key. If using Nitro Enclave attestation, the KMS key policy should include a condition on the enclave's PCR values:

```json
{
  "Effect": "Allow",
  "Principal": { "AWS": "arn:aws:iam::ACCOUNT:role/INSTANCE-ROLE" },
  "Action": "kms:Decrypt",
  "Resource": "*",
  "Condition": {
    "StringEqualsIgnoreCase": {
      "kms:RecipientAttestation:PCR0": "<PCR0-value-from-manifest>"
    }
  }
}
```

### Software Dependencies

**Build host** (compiling binaries and producing EIF files):

- Go 1.26+
- Docker, including the `buildx` plugin (`docker buildx version` to verify)
- Python 3 (the EIF build pipes `nitro-cli build-enclave` JSON output through `python3` to write the PCR manifest)
- `aws-nitro-enclaves-cli` and `aws-nitro-enclaves-cli-devel` (the AWS Nitro Enclaves CLI)
- For cross-architecture EIF builds, QEMU `binfmt_misc` (`docker run --privileged --rm tonistiigi/binfmt --install all`)
- `aws` CLI (for credential verification and `kms encrypt` of the CA key)

**Runtime host** (where the enclave runs):

- `nitro-cli` (provided by `aws-nitro-enclaves-cli`)
- `nitro-enclaves-allocator.service` running
- Docker is **only** required on the runtime host if you intend to rebuild the EIF in place using the shipped `/usr/share/cerberus/Dockerfile` (see [Updating the EIF](#updating-the-eif-enclave-image)). The `cerberus-signer` RPM does **not** pull docker in as a dependency, so install it separately if needed.

**Development / CI:**

- `golangci-lint`, `gosec`, `govulncheck`

---

## Configuration

### ssh-cert-api Environment Variables

| Variable               | Default               | Description                                                                                               |
| ---------------------- | --------------------- | --------------------------------------------------------------------------------------------------------- |
| `CONFIG_PATH`          | `configs/config.yaml` | Path to authorization config file                                                                         |
| `AWS_REGION`           | `us-east-1`           | AWS region for the host's attested KMS `Decrypt` during CA-key load                                       |
| `KMS_POLICY_CANARY_PATH` | — (check off)       | Optional. Path to a throwaway ciphertext under the **same CMK** as the CA key (max 64 KiB). When set, startup proves a non-attested `kms:Decrypt` is denied before the CA key is released to the enclave; see [KMS policy canary](kms-attestation-policy.md#startup-check-kms-policy-canary). A set-but-blank, missing, empty or oversize file refuses to start |
| `CERBERUS_SIGNER_ENDPOINT` | —                 | Override the signer dial target as `scheme://addr` (e.g. `vsock://16:5000`, `tcp://127.0.0.1:5000`, `unix:///run/usbhsm.sock`). Unset → the compile-time VSOCK CID `16` / port `5000` in `constants/`. |
| `RATE_LIMIT_RPS`       | `5`                   | Per-principal `/sign` rate limit, requests per second                                                     |
| `RATE_LIMIT_BURST`     | `10`                  | Per-principal burst allowance                                                                             |
| `LOG_FORMAT`           | `text`                | `json` emits structured slog JSON for log aggregation; anything else emits human-readable text            |
| `DEBUG`                | `false`               | Enable debug-level logging                                                                                |

> The Kerberos **keytab path is not an environment variable** — it is set via the `keytab_path` field in `config.yaml`. The keytab must be mode `0600` or `0400`; group/world-readable keytabs refuse startup.

### ssh-cert-signer Environment Variables

| Variable              | Default                       | Description                                                                                                                                                                                                         |
| --------------------- | ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `CA_KEY_FILE_PATH`    | `/app/ca_key.enc`             | Path to KMS-encrypted CA private key (non-secret ciphertext baked into the EIF)                                                                                                                                    |
| `CA_PUBLIC_KEY_PATH`  | `/app/ca_key.pub` (set in the EIF) | Path to the CA public key, baked into the EIF alongside the ciphertext and covered by PCR0. The packaged `Dockerfile` COPYs `ca_key.pub` and sets this variable, so the pin is **active by default** in packaged builds: the enclave verifies the decrypted CA key's public half against it and refuses on mismatch (defense-in-depth on top of the KMS key policy). The enclave code itself still treats the pin as opt-in — an EIF built without `ca_key.pub` and without this variable logs `loadkey.ca_pubkey.unpinned` at WARN and proceeds. A variable that is set but empty (or whitespace) is a misconfiguration and the load is refused; only an absent variable opts out. To opt out, remove the `ca_key.pub` COPY/ENV from the `Dockerfile`. |
| `AWS_REGION`          | `us-east-1`                   | AWS region for KMS operations (used by the **host** when it calls `kms:Decrypt` on behalf of the enclave)                                                                                                          |
| `REQUIRE_ATTESTATION` | `true` when `/dev/nsm` exists | If `true`, the signer generates an NSM attestation document for the host-mediated KMS Decrypt flow. Set to `false` only for local development without a Nitro device — never in production. Accepts `true/1/yes` or `false/0/no` (case-insensitive); when **unset** it auto-detects `/dev/nsm`. Any other value (a typo, or an explicitly empty string) is rejected at startup so a misconfiguration fails closed instead of silently disabling attestation. |
| `LOG_FORMAT`          | `text`                        | `json` emits structured slog JSON; anything else emits text                                                                                                                                                         |
| `DEBUG`               | `false`                       | Enable debug-level logging                                                                                                                                                                                          |

### Authorization Config (config.yaml)

The API service uses a YAML configuration file to define authorization policies. Key fields:

```yaml
# Kerberos keytab for authenticating incoming requests
keytab_path: "/etc/krb5.keytab"

# Optional: keytab entry that decrypts service tickets, e.g. "HTTP/cerberus.example.com".
# Omitted: use the entry for the SPN named in each client's ticket.
service_principal: ""

# Optional: realms whose tickets must carry a PAC. List every Active Directory realm.
# require_pac_realms: ["CORP.EXAMPLE.COM"]

# Listen address (default: ":8443")
listen: ":8443"

# TLS certificate and key paths (defaults: "cert.pem", "key.pem")
tls_cert: "/etc/cerberus/cert.pem"
tls_key: "/etc/cerberus/key.pem"

# Optional: realms whose @REALM suffix is stripped before the static members:
# match, so members can be listed by bare short name (alice) instead of the
# full alice@REALM.COM. Omit to keep exact uid@REALM matching. When enabled,
# write members: for the listed realms as bare names. See "Realm stripping".
# strip_realms:
#   - "REALM.COM"

# Authorization groups
groups:
  backend-engineers:
    members:
      - "alice@REALM.COM"
      - "bob@REALM.COM"
    certificate_rules:
      validity: "8h"                         # Max certificate lifetime
      allowed_principals:                     # Principals the user may request (* = wildcard; `root: global-root` maps)
        - "root"
        - "ec2-user"
      permissions:                            # SSH certificate extensions
        permit-X11-forwarding: ""
        permit-agent-forwarding: ""
        permit-port-forwarding: ""
        permit-pty: ""
        permit-user-rc: ""
      static_attributes:                      # Custom key-value pairs embedded in cert
        team@example.com: "backend"          # Namespace custom names per PROTOCOL.certkeys §4
        access-level@example.com: "production"
      critical_options:                       # SSH critical options
        source-address: "10.20.30.0/24"
```

**Authorization flow**: The API matches the authenticated Kerberos principal against group membership. When a user belongs to multiple groups, the API picks the **first group in alphabetical order by group name** whose `allowed_principals` cover **every** principal in the request. Principals are *not* combined across two different groups within a single request — pick the right group, or the request is rejected with `403`. An `allowed_principals` entry may be a plain name or a mapping `requested: issued` (e.g. `root: global-root`); the winning group's mapping is applied to the request, so the certificate carries the mapped name instead of the requested one, and mapping targets are not themselves requestable — see [Role principals with Cerberus principal mapping](#role-principals-with-cerberus-principal-mapping). The one exception is the caller's own uid when `self_principal` is enabled and permits it (see below): it always "rides along" with whatever a matching group grants, so e.g. requesting `["root", "<your own uid>"]` succeeds via a group that only lists `root`, as long as `self_principal` would separately allow your own uid. Enforcement is in `ssh-cert-api/internal/authz/casbin.go`.

**All-principals expansion** (`all_principals: true`): a `/sign` request may set `all_principals: true` (mutually exclusive with `principals`) to mint a cert for **every** principal in the user's **first group** (alphabetically). The API expands that group's finite `allowed_principals` into its set of *issued* names (a mapping entry such as `root: global-root` contributes `global-root`), deduped and capped at 100. If the selected group grants `allowed_principals: ["*"]` (any principal), the request is **refused with a 400** — an unbounded set cannot be enumerated into a certificate; the caller must request explicit principals instead. The `cssh` client exposes this as `cssh --sign-only --all-principals` (see `docs/cssh.md`).

**Self-service certificates**: with the top-level `self_principal:` block enabled, an authenticated user may obtain a cert for their **own short uid** — `jsmith@FOO.COM` → principal `jsmith` — without being enumerated in any group. Granted three ways:

- **Explicitly** — a `/sign` request with `self_principal: true` (mutually exclusive with `principals`/`all_principals`); the server derives the uid from the authenticated identity and issues a cert for *exactly* that uid. This is what `cssh --self --sign-only` sends.
- **Implicitly, alone** — a normal request whose `principals` are **exactly** the caller's own uid (e.g. `jsmith` requesting `["jsmith"]`) that no group covers is accepted via the self path, using `self_principal.certificate_rules`. The "requested principal equals the authenticated uid" check *is* the verification. This is what makes a plain `cssh jsmith@host` (or `cssh host` when the login equals your uid) connect succeed without group membership.
- **Implicitly, combined with a group grant** — a request naming the caller's own uid *alongside* other principals (e.g. `jsmith` requesting `["jsmith", "root"]`) is accepted as long as some single group covers every principal **other than** the caller's own uid; `self_principal` supplies the caller's own uid for free, riding along on that group's `CertificateRules`. This is what lets a user whose group grants `root` (but not their own uid) request `["<their uid>", "root"]` in one `/sign` call instead of two. A request for any principal that is neither the caller's own uid nor covered by a single group is still refused.

It is constrained so it stays safe:

- **Realm allowlist** (`self_principal.realms`): only callers whose Kerberos realm is listed may self-issue. This blocks the cross-realm collision where `jsmith@FOO.COM` and `jsmith@BAR.COM` would both map onto local account `jsmith`. Single-realm shops list their one realm.
- **Denylist** (`self_principal.deny`): short uids that may never be self-issued **by their own principal**, in any of the three ways above. There is **no hardcoded floor on `root`** — self_principal is the intended replacement for static root SSH keys, so a caller whose own uid is `root` (e.g. a Kerberos principal `root@REALM` used for host-to-host automation) is self-issued a `root` cert like any other uid, as long as their realm is allowlisted. Add `root` to `deny` yourself if you want to keep blocking it (entries match case-insensitively, so `Root@REALM` is refused too); add your other shared/role accounts (`deploy`, `postgres`, …) either way. An entry is either a short uid, denied in every realm (`root`), or a full identity, denied in that realm only (`root@EXAMPLE.COM`): each entry is compared with both the caller's short uid and the caller's full `uid@REALM`. A uid that itself contains `@`, such as an OIDC e-mail claim, is listed as is (`alice@example.org`). Note this denylist is keyed on the *requesting caller's own uid*, not on principal names in a request — it never blocks `jsmith` from requesting `root` through a group that actually grants it, even if `root` sits on `self_principal.deny`.
- **This path is independent of group membership.** The self-eligibility check (`selfEligibleUID`) never consults Casbin or group config, so no group the caller belongs to — or doesn't belong to — can block or override whether the caller's own uid is self-issuable; the realm allowlist and denylist above are the only gates. Group config only decides what *other* principals, if any, are combined into the same request.
- **Cert parameters** come from `self_principal.certificate_rules` when the caller's own uid is granted alone, or from the matching group's `certificate_rules` when combined with a group grant; in both cases `self_principal.certificate_rules.allowed_principals` is ignored (the principal is the uid).
- **The server is still the final gate.** A self-issued `jsmith` cert only opens accounts sshd authorizes for principal `jsmith` (by default the local account named `jsmith`, or an [AuthorizedPrincipalsFile](#authorizedprincipalsfile-advanced-1-to-1-mapping) mapping). In a fleet where accounts are provisioned per-human with matching names, the blast radius is exactly the user's own account. Pair it with `AuthorizedPrincipalsFile` for explicit identity→account mapping.

Config:

```yaml
self_principal:
  enabled: true
  realms: [EXAMPLE.COM]        # allowlist; a caller's realm must be listed
  deny: [deploy]               # add 'root' here too if you want to keep denying it
  certificate_rules:
    validity: "8h"
    permissions:
      permit-pty: ""
```

In the `cssh` client: `cssh --self --sign-only` explicitly fetches your own cert (the flag requires `--sign-only`), and a normal `cssh jsmith@host` / `cssh host` connect is accepted implicitly via the self path. See `docs/cssh.md`.

**Realm stripping** (`strip_realms:`): SPNEGO/GSSAPI authenticates users as `uid@REALM.COM`, so by default every static `members:` entry must be written in that fully-qualified form. Listing a realm under the top-level `strip_realms:` removes the `@REALM` suffix from an authenticated principal **before** the static `members:` match, letting you enumerate members by bare short name (`alice`) instead of `alice@REALM.COM`. It is opt-in and off by default; an empty or omitted list preserves exact `uid@REALM` matching.

- **Scoping is per-realm, deliberately.** Only principals whose realm is listed are stripped; identities in unlisted realms keep the full `uid@REALM` form. `alice@EXAMPLE.COM` and `alice@OTHER.COM` therefore never collapse onto the same `members:` entry unless you list **both** realms — do that only if that collision is intended.
- **When enabled, write `members:` for the listed realms as bare names.** With `strip_realms: ["REALM.COM"]`, the lookup key for `alice@REALM.COM` becomes `alice`, so the group must list `alice`, not `alice@REALM.COM` (the latter would no longer match). Members in *unlisted* realms are still listed in full form.
- **A username that contains `@` is never stripped.** The realm is removed only when what remains has no `@` of its own. An identity such as `bob@PARTNER.COM` authenticated in the stripped realm `DEV.EXAMPLE.COM` (Kerberos principal `bob@PARTNER.COM@DEV.EXAMPLE.COM`, or an e-mail style username) is no longer matched by its short form: list it in full (`bob@PARTNER.COM@DEV.EXAMPLE.COM`). Before this rule it was reduced to `bob@PARTNER.COM` and could match a member entry written for a different realm.
- **LDAP-backed groups are unaffected.** `strip_realms` touches only the static `members:` lookup. The LDAP resolver always receives the full `uid@REALM` string, so realm routing for `ldap_groups:` is unchanged.
- **Matching is case-sensitive.** Kerberos realms are conventionally uppercase; a lowercase entry strips nothing and is surfaced at startup as `slog.Warn("config.strip_realm.lowercase", "key", ...)`. A blank/whitespace entry is a hard startup failure.
- Audit logs (`auth.success`, `sign.request`) and the per-principal rate limiter always key on the full `uid@REALM`, regardless of this setting (the limiter folds the key to lower case, so `Alice@REALM` and `alice@REALM` share one bucket; the logs and KeyID keep the exact spelling).

**Kerberos client names and the PAC** (`require_pac_realms:`): the name in a Kerberos ticket is the name the requester asked the KDC for. An Active Directory KDC resolves that name through more than one attribute of an account, so the name in a ticket is not always the account's own name; the PAC in the same ticket carries the account name (sAMAccountName) of the account the KDC authenticated. The API checks three things on every ticket, after the ticket and its authenticator have verified:

- **The client name must be a login.** Only a one-part name of the ordinary principal type is accepted (`alice`, `WEB1$`). A multi-part name (`host/build.example.com`, `alice/admin`) and any other name type, including an enterprise name (`user@domain` requested as one name), are refused with `auth.kerberos.name_refused`. A static `members:` entry written as a multi-part name can therefore never match; it is reported at startup as `config.member.multi_part_name`.
- **A PAC must name the client.** When the ticket carries a PAC, the account name in it must equal the ticket's client name, ignoring ASCII case only. A mismatch is refused with `auth.kerberos.pac_name_mismatch`. This is always on and needs no configuration. Users must therefore authenticate under their account name: a ticket obtained under another name for the same account (a userPrincipalName whose first part differs from the account name, for example) is refused.
- **A listed realm must present a PAC.** The check above needs a PAC to read, and a requester can ask an Active Directory KDC to leave it out. List every Active Directory realm under the top-level `require_pac_realms:` and a ticket from one of them without a PAC is refused with `auth.kerberos.pac_missing`. Matching ignores case; an entry must be a bare realm name (an entry with `@`, whitespace or a control character is a hard startup failure). Do **not** list a realm whose KDC issues no PAC (MIT, Heimdal): every ticket from it would be refused. A realm that sends a PAC but is not listed is logged once per start as `auth.kerberos.pac_not_required`; treat that line as a to-do. The list in force is logged at startup as `auth.kerberos.pac_required`.

The setting decides which tickets are accepted, not what an accepted identity is issued, so it is not part of the policy fingerprint and changing it does not make clients re-sign.

### OIDC / OAuth Bearer Authentication

Cerberus can accept **OIDC bearer tokens** (`Authorization: Bearer <JWT>`) as a second authentication method alongside Kerberos/SPNEGO — for users backed by a cloud IdP (Okta, Azure AD, Google, Keycloak, …) rather than a Kerberos ticket. It is opt-in via the top-level `oauth:` block; omit it (or set `enabled: false`) and the service behaves exactly as a Kerberos-only deployment. When enabled the API dispatches on the `Authorization` scheme — `Negotiate` → Kerberos, `Bearer` → OIDC — and an unauthenticated `/sign` is challenged with **both** `WWW-Authenticate: Negotiate` and `WWW-Authenticate: Bearer`.

Tokens are validated **entirely offline**: the issuer's JWKS is discovered at startup (`/.well-known/openid-configuration`) and cached (refreshed on key rotation, at most once per 30 seconds); every request verifies the JWT signature, `iss`, `aud`, and `exp`/`nbf`/`iat` (with `leeway` clock-skew tolerance). The enclave is never involved — validation happens entirely on the host, which already has network.

**Identity vs authorization.** The token's `username_claim` plus the configured `realm` label form the `Username@Realm` identity used for the cert `KeyID`, audit logs, and per-principal rate limiting — the same contract a Kerberos principal has. **Authorization is separate**: it comes from the token's `groups_claim`, whose values are matched against per-group `oidc_groups:` bindings, exactly parallel to LDAP `ldap_groups:`. The groups claim never influences the cert identity, and the identity claims never grant access. OIDC requests are authorized **only** via `oidc_groups` — an OIDC identity never matches a static `members:` entry or an LDAP group even if its `realm` label collides with a Kerberos/LDAP realm (the namespaces are isolated in `candidateGroups`), so the label is a cosmetic identity tag for authz purposes.

| Key | Meaning | Default |
| --------------- | ------------------------------------------------------------------ | ------------- |
| `enabled` | Turn OIDC bearer auth on | `false` |
| `issuer` | OIDC issuer URL (discovery base); must be `https://` (`http://` only for `localhost` or a loopback address, refused at config load otherwise); the discovered `jwks_uri` must be https as well; startup fails fast if unreachable | — (required) |
| `audiences` | Acceptable `aud` values; a token must carry at least one | — (required) |
| `username_claim` | Claim used as the short uid | `sub` |
| `groups_claim` | Claim (JSON array) matched against `oidc_groups:` | `groups` |
| `realm` | Synthetic realm label for the `Username@Realm` identity | — (required) |
| `algorithms` | Accepted JWS signing algorithms (asymmetric only) | `["RS256"]` |
| `leeway` | Clock-skew tolerance for `exp`/`nbf`/`iat` | `60s` |
| `http_timeout` | Timeout for discovery and JWKS fetches | `5s` |

```yaml
oauth:
  enabled: true
  issuer: "https://idp.example.com"
  audiences: ["cerberus"]
  username_claim: "preferred_username"
  groups_claim: "groups"
  realm: "OIDC"
  algorithms: ["RS256"]
  leeway: "60s"
  http_timeout: "5s"

groups:
  oidc-admins:
    oidc_groups: ["platform-eng"]        # matched against the token's groups claim
    certificate_rules:
      validity: "8h"
      allowed_principals: ["root"]
      permissions: { permit-pty: "" }
```

**Setup.**

1. Register this service with the IdP and note the audience/client identifier it mints into tokens; list it under `audiences`.
2. Choose `username_claim` (`sub` is stable but opaque; `preferred_username`/`email` are human-readable) and a `groups_claim` your IdP populates.
3. Pick a `realm` label **distinct from every Kerberos and LDAP realm and every `strip_realms` entry** — a collision would misroute OIDC identities into LDAP, strip their realm, or make them indistinguishable from a Kerberos principal. Startup refuses a `realm` equal (case-insensitively) to an LDAP backend realm, a `strip_realms` entry, the `@REALM` of a static `members:` entry or the `service_principal` realm. When `self_principal` is enabled but the OIDC `realm` is not in `self_principal.realms`, startup warns (`config.oauth.realm_not_self_eligible`): OIDC users then never get a self principal.
4. Map IdP groups to Cerberus groups with `oidc_groups:`. A group has exactly one membership source — `oidc_groups` cannot coexist with `members:` or `ldap_groups:`.

**Security notes.**

- **Algorithm-confusion is blocked two ways:** only asymmetric algorithms are accepted (`none` and any HMAC `HS*` are rejected at config load **and** at verification), so the issuer's public keys can never be abused as an HMAC secret.
- **Group authorization is namespace-isolated.** An OIDC request resolves membership *only* from `oidc_groups`, never static `members:` or LDAP, so a token's `username_claim` can never grant a Kerberos/LDAP group even if `realm` collides with a real realm.
- **`self_principal` + OIDC needs a trustworthy username claim.** If `self_principal` is enabled *and* the OIDC `realm` is listed in `self_principal.realms`, an OIDC user can self-issue a cert for their `username_claim` value. Use a claim the user cannot edit at the IdP and that is unique per person (`sub` is safest; `email`/`preferred_username` only if the IdP guarantees them). A mutable or non-unique claim would let one user self-issue for another's uid, and also conflates audit logs and rate-limit buckets.
- **Client tokens are cached on disk.** `cssh` can obtain a token via the OAuth 2.0 Device Authorization Grant (`cssh --oauth` / `CSSH_AUTH=oidc`), caching the access token and (when the IdP grants `offline_access`) a refresh token under `~/.cache/cerberus/oidc-token.json` (mode `0600`) with silent refresh; callers may also supply a token out-of-band. A leaked token — or the cached refresh token — is replayable until it expires or is revoked at the IdP, so treat the cache as a credential and keep `leeway` small (default 60s; > 2m is warned as `config.oauth.leeway_long`). See `docs/cssh.md`.
- **Network-restrict the bearer edge.** A token that no cached key verifies (unknown or absent `kid`, bad signature) asks for a JWKS refetch in the auth middleware *before* the per-principal rate limiter. The key set is refetched at most once per 30 seconds (successful or not), so a flood of bogus tokens costs the IdP at most two requests a minute and never pushes requests through to it; the flip side is that a rotated IdP signing key is not trusted until up to 30 seconds after the first token signed with it arrives. Independently of failures, a cached key set older than 15 minutes is refreshed before it is used, and if that refresh fails verification fails closed (`oidc.jwks.stale`, logged once per outage; `oidc.jwks.recovered` when it ends), so a key the IdP has withdrawn stops being trusted within 15 minutes and an IdP outage longer than that rejects every bearer token. Protect the edge with the same network ACL you use for `/health` and `/metrics`.
- **Startup couples to the IdP.** Like the LDAP initial-bind probe, the API refuses to start if issuer discovery fails.

**Troubleshooting.**

| Symptom | Cause / fix |
| ------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| `401` with `WWW-Authenticate: Negotiate` + `Bearer` | Missing/invalid credential; expected for the first probe. Send a valid bearer token. |
| `token verification failed` in `auth.failed` | Bad signature, wrong `iss`, unknown `kid`, or a disallowed `alg`. Confirm `issuer` matches the token and the signing alg is in `algorithms`. |
| `token audience … not in the allowed set` | The token's `aud` isn't in `audiences`. Add this service's audience. |
| `token expired` / `token not yet valid` | Clock skew between IdP and host beyond `leeway`; sync NTP or raise `leeway` slightly. |
| `username claim "…" is empty or missing` | The `username_claim` isn't present in the token; pick a claim the IdP emits. |
| Authenticated user gets `403` | Their token's `groups_claim` values match no `oidc_groups:` binding. (A group using `oidc_groups` while `oauth.enabled` is false is a hard startup error, not a 403.) |
| Startup aborts: `Failed to initialize OIDC authenticator` | Issuer discovery failed — unreachable/misconfigured `issuer`, or `http_timeout` too low. |

### Validation Constraints

| Constraint                 | Value                   |
| -------------------------- | ----------------------- |
| Max certificate validity   | 24 hours                |
| Max principals per request | 100                     |
| Clock skew tolerance       | 300 seconds (5 minutes) |
| Nonce size                 | 32 bytes                |
| API read/write timeout     | 10 seconds              |
| Enclave read/write timeout | 5 seconds               |
| VSOCK connection deadline  | 30 seconds              |

### SSH Certificate Extensions and Critical Options

OpenSSH dispatches certificate extensions and critical options through a hardcoded table in `auth-options.c` (`cert_parse_options`). Anything outside that table that appears in an issued certificate is handled as follows:

- **Unknown extension** → sshd logs `Certificate extension "<name>" is not supported` at `LogLevel INFO` and **ignores** it. The cert still authenticates.
- **Unknown critical option** → sshd logs an `error` and **rejects** the certificate.

This is why `permissions:` in a group's `certificate_rules` should only contain names from the recognized extensions list, and `critical_options:` should only contain names from the recognized critical options list. `static_attributes:` is the place for custom metadata — those land in the cert's extensions list and are read by downstream tooling (e.g., `ssh-keygen -L -f cert.pub`), not by sshd's authorization logic. Config load enforces the split: `force-command`, `source-address` and `verify-required` are refused under `permissions:` and `static_attributes:` (sshd would ignore them there, silently dropping the restriction); the standard extensions (`permit-pty` and friends, `no-touch-required`) are refused under `critical_options:` (sshd rejects a certificate with an unrecognised critical option); `login-as-principal@cerberus` is reserved everywhere (use `login_as_issued: true`); and a key may not appear in both `permissions:` and `static_attributes:`.

#### Recognized by stock OpenSSH

| Type            | Name                      | Effect                                                                      |
| --------------- | ------------------------- | --------------------------------------------------------------------------- |
| Extension       | `permit-X11-forwarding`   | Allow `ssh -X` / `-Y`                                                       |
| Extension       | `permit-agent-forwarding` | Allow `ssh -A`                                                              |
| Extension       | `permit-port-forwarding`  | Allow `-L`, `-R`, `-D`                                                      |
| Extension       | `permit-pty`              | Allow PTY allocation (required for interactive shells)                      |
| Extension       | `permit-user-rc`          | Run user's `~/.ssh/rc` on connection                                        |
| Extension       | `no-touch-required`       | FIDO/U2F: skip the touch requirement                                        |
| Extension       | `login-as-principal@cerberus` | Read by `cssh`, ignored by sshd: log in as the cert's single principal (set `login_as_issued: true`) |
| Critical option | `force-command`           | Override the user's command with the value (e.g., restrict to `rsync` only) |
| Critical option | `source-address`          | Comma-separated CIDR list; cert is only valid from these addresses          |
| Critical option | `verify-required`         | FIDO/U2F: require user verification (PIN/biometric) in addition to presence |

Anything else — including names cerberus operators add via `static_attributes:` — falls through to the "not supported" branch. That's expected and harmless.

#### Custom extension naming

Per the SSH certificate spec ([PROTOCOL.certkeys §4, "Custom Extensions"](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.certkeys)), names that are not defined by OpenSSH **must** be namespaced as `name@domain` to avoid collisions with future standard extensions. Cerberus example configs use `name@example.com`; replace the domain with your organization's. Namespacing does **not** suppress the sshd warning — the dispatch table is still hardcoded — but it documents intent and prevents collisions if OpenSSH later adopts a standard extension with the same bare name.

At startup, `ssh-cert-api` walks every group's `static_attributes:` and emits one structured `slog.Warn("config.static_attribute.not_namespaced", "group", ..., "key", ...)` per bare key. This is non-fatal — the service still starts — so legacy deployments can migrate gradually, but the warning surfaces the migration debt in operator logs.

#### Acting on custom extensions server-side

Stock sshd cannot make authorization decisions based on a custom extension; the dispatch is hardcoded. If you need to gate logins on `team`, `access-level`, etc., use `AuthorizedPrincipalsCommand` in `sshd_config`:

```
AuthorizedPrincipalsCommand /usr/local/bin/check-cert-policy %u %k %t %f
AuthorizedPrincipalsCommandUser nobody
```

The script receives the certificate, runs `ssh-keygen -L -f -` against it, and writes the allowed principals (or nothing, to deny) on stdout.

---

## Building

### Build Binaries

```bash
# Build both services (creates .amd64 and .arm64 binaries)
make build

# Build individual services
make -C ssh-cert-api build
make -C ssh-cert-signer build
```

### Build Enclave Image Files (EIF)

**Prerequisite — the encrypted CA key must already exist at `ssh-cert-signer/ca_key.enc`.** The `Dockerfile` `COPY`s this file into the image, so the encrypted key is baked into the EIF. Without it, `docker buildx build` will fail with a `COPY` error. To create it:

```bash
make -C ssh-cert-signer encrypt-ca-key KMS_KEY_ARN=arn:aws:kms:<region>:<account>:key/<key-id>
# or, if you already have ca_key.enc somewhere else:
cp /path/to/ca_key.enc ssh-cert-signer/
```

Then build:

```bash
# This host's architecture
make eif

# Force a specific one
make eif-amd64
make eif-arm64
```

An EIF can only be built on hardware of the architecture it targets: `nitro-cli` assembles the image around the kernel and bootstrap blobs under `/usr/share/nitro_enclaves/blobs`, and only the host's architecture is present there. `docker buildx` will happily emulate a foreign-arch container and `nitro-cli` will then fail on the missing blobs, so `make eif` builds only the native one, and `make eif-<other-arch>` refuses up front with that explanation. Build the other architecture on hardware of that architecture. (`ALLOW_CROSS_EIF=1` overrides the refusal for a host that genuinely has the target's blobs installed.)

The enclave image's inputs are fixed so that PCR0 only moves when you change something: the `Dockerfile` pins its base to `amazonlinux:2023@sha256:<index digest>` (the multi-arch index, so both architectures resolve through one pin; the file has the refresh command), and `make build-<arch>` compiles the signer with `CGO_ENABLED=0 -trimpath -buildvcs=false`, so the binary is static and carries neither the builder's paths nor its VCS state. This is **not** a claim that the EIF is bit-for-bit reproducible: file timestamps in the image layers and the `nitro-cli` build itself are still inputs. **The first EIF built from a tree with the pinned base has a different PCR0 from any earlier one** (the base moved, and the binary changed): update the KMS policy's PCR0 condition from the new `pcr-manifest-<arch>.json` before deploying it. Bumping the base digest (Dependabot opens a PR for it) changes PCR0 again.

**Output files:**
- `ssh-cert-signer/ssh-cert-signer-amd64.eif`
- `ssh-cert-signer/ssh-cert-signer-arm64.eif`
- `ssh-cert-signer/pcr-manifest-amd64.json` — Contains PCR0, PCR1, PCR2 values
- `ssh-cert-signer/pcr-manifest-arm64.json`

> **Important**: Because `ca_key.enc` is baked into the EIF, any CA key rotation (or any code/binary change) produces a new PCR0. After building a new EIF, update the KMS key policy with the new PCR values from the manifest **before** deploying the new EIF if using attestation-based conditions — see [Updating the EIF](#updating-the-eif-enclave-image).

### Clean Build Artifacts

```bash
make clean
```

---

## RPM Packaging

Cerberus provides RPM packaging for Amazon Linux 2023, RHEL 9+, and Fedora. The spec produces two subpackages by default, plus one optional package:

| Package               | Contents                                                                                                                              |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `cerberus-api`        | API binary, systemd unit, sysconfig, example config, `cerberus` user/group                                                            |
| `cerberus-signer`     | Signer binary, Dockerfile, systemd unit, sysconfig, enclave lifecycle script                                                          |
| `cerberus-signer-eif` | **Conditional.** A prebuilt Enclave Image File. Built automatically when the tree holds CA key material (see below); carries CA key material — per-deployment, per-arch |

> By default the `cerberus-signer` RPM does **not** ship the Enclave Image File. The EIF bakes in the KMS-encrypted CA key (the `Dockerfile` `COPY`s `ca_key.enc` into the image) and pins a deployment-specific PCR0, so it is a per-deployment artifact rather than a redistributable one. The default flow is to build it with `make eif-<arch>` and drop it into `/usr/share/cerberus/` after installing the RPM (see [Post-Install Setup](#post-install-setup-rpm), step 4).
>
> If you prefer to ship a deployment as a single artifact, the `cerberus-signer-eif` package does that. It is built **automatically** when the working tree holds the CA key material the EIF is made from — `ssh-cert-signer/ca_key.enc` and `ca_key.pub` — so a deployment tree produces a complete deployment. A tree without them (a CI or upstream build) is unaffected and produces exactly the packages it always did; `--no-eif` opts out, and `--eif <path>` names an EIF explicitly. It bundles one prebuilt EIF at `/usr/share/cerberus/ssh-cert-signer.eif`. Because that EIF carries the KMS-encrypted CA private key **and** the PCR0-pinned public key, this package is **per-deployment and per-architecture** — treat it as sensitive and distribute it **only over an operator-controlled channel, never a shared or public repository** (see the [Threat Model](THREAT-MODEL.md) note on the RPM channel).

### Building RPMs

**Prerequisites:**

```bash
# Amazon Linux 2023 / Fedora / RHEL 9+
sudo dnf install rpm-build rpmdevtools golang make rsync
```

**Build locally:**

```bash
./packaging/rpm/build-rpm.sh
```

**Build in a clean mock chroot:**

```bash
./packaging/rpm/build-rpm.sh --mock
```

**Bundling the EIF (`cerberus-signer-eif`):**

On a deployment tree this needs no flag. `build-rpm.sh` looks for `ssh-cert-signer/ca_key.enc` and `ca_key.pub`; when both are present it builds the EIF package too, using `ssh-cert-signer/ssh-cert-signer-<arch>.eif` for the host architecture — building it first via `make -C ssh-cert-signer eif-<arch>` if that file is missing and the host has `nitro-cli` and `docker`. A host without enclave tooling says so and builds the ordinary packages without the EIF.

```bash
./packaging/rpm/build-rpm.sh                                          # EIF package if CA material is present
./packaging/rpm/build-rpm.sh --no-eif                                 # never build it
./packaging/rpm/build-rpm.sh --eif ssh-cert-signer/ssh-cert-signer-amd64.eif   # name one explicitly
```

The build **refuses** if `ca_key.enc` turns out to be a plaintext private key rather than KMS ciphertext — the state a failed `make encrypt-ca-key` leaves behind, since it preserves the plaintext rather than destroying an un-backed-up key. Packaging that would publish an unencrypted CA key inside the EIF.

`--eif` is incompatible with `--mock` (the per-deployment EIF must be built on a trusted host, not a clean chroot), and detection is skipped under `--mock` for the same reason. The EIF's architecture must match the RPM build architecture. The resulting `cerberus-signer-eif` RPM carries CA key material — see the note under [RPM Packaging](#rpm-packaging).

Output RPMs are placed in `rpmbuild/RPMS/<arch>/`. When an EIF is bundled, the **PCR manifest** (`pcr-manifest-<arch>.json`) is copied there too, so the measurements travel with the artifacts they describe — a PCR-conditioned KMS key policy has to be updated to the new PCR0 **before** the new EIF is deployed (see [KMS attestation policy](kms-attestation-policy.md)).

### Installing

```bash
# Amazon Linux 2023 / Fedora / RHEL 9+
sudo dnf install rpmbuild/RPMS/x86_64/cerberus-api-*.rpm
sudo dnf install rpmbuild/RPMS/x86_64/cerberus-signer-*.rpm
```

### RPM File Locations

When installed via RPM, files are placed at standard FHS paths:

| File                  | RPM Path                                          | Notes                                                    |
| --------------------- | ------------------------------------------------- | -------------------------------------------------------- |
| API binary            | `/usr/bin/ssh-cert-api`                           | —                                                        |
| Signer binary         | `/usr/bin/ssh-cert-signer`                        | —                                                        |
| API systemd unit      | `/usr/lib/systemd/system/cerberus-api.service`    | —                                                        |
| Signer systemd unit   | `/usr/lib/systemd/system/cerberus-signer.service` | —                                                        |
| API sysconfig         | `/etc/sysconfig/cerberus-api`                     | `%config(noreplace)`                                     |
| Signer sysconfig      | `/etc/sysconfig/cerberus-signer`                  | `%config(noreplace)`                                     |
| Example config        | `/usr/share/cerberus/config.yaml.example`               | Copy to `config.yaml`                                    |
| Enclave wrapper       | `/usr/libexec/cerberus/run-enclave.sh`            | Used by systemd                                          |
| Dockerfile            | `/usr/share/cerberus/Dockerfile`                  | For building EIFs                                        |
| EIF                   | `/usr/share/cerberus/ssh-cert-signer.eif`         | Operator copies post-install, **or** shipped by the optional `cerberus-signer-eif` package |
| Log directory         | `/var/log/cerberus/`                              | Owned by `cerberus` user                                 |
| vsock-watch binary    | `/usr/bin/cerberus-vsock-watch`                   | Optional — `docs/vsock-connect-detection.md`             |
| vsock-watch unit      | `/usr/lib/systemd/system/cerberus-vsock-watch.service` | Optional, own `cerberus-audit` service account       |
| vsock-watch sysconfig | `/etc/sysconfig/cerberus-vsock-watch`             | `%config(noreplace)`                                      |
| vsock-watch auditd rule | `/etc/audit/rules.d/61-cerberus-vsock.rules`    | `%config(noreplace)` — reload with `augenrules --load`    |

### Post-Install Setup (RPM)

1. Copy and edit the configuration:
   ```bash
   sudo cp /usr/share/cerberus/config.yaml.example /etc/cerberus/config.yaml
   sudo vim /etc/cerberus/config.yaml
   ```
2. Place the Kerberos keytab:
   ```bash
   sudo cp krb5.keytab /etc/cerberus/krb5.keytab
   sudo chown cerberus:cerberus /etc/cerberus/krb5.keytab
   sudo chmod 600 /etc/cerberus/krb5.keytab
   ```
3. Place TLS certificate and key (update paths in `config.yaml`). The **private key must be owned by the service user (`cerberus`) with mode `0600` or `0400`**; the API refuses to start if `tls_key` is group- or world-accessible (see [TLS private key permissions](#tls-private-key-permissions)).
   ```bash
   sudo chown cerberus:cerberus /etc/cerberus/key.pem
   sudo chmod 600 /etc/cerberus/key.pem
   ```
4. **Place the EIF** at `/usr/share/cerberus/ssh-cert-signer.eif`. *Skip this step if you installed the optional `cerberus-signer-eif` package — it already put the EIF there.* Otherwise build (or copy) the EIF, **renaming on copy** to `ssh-cert-signer.eif`. The RPM is per-architecture, so only one EIF arch is ever valid for a given host — the sysconfig points at a single arch-less path:
   ```bash
   # x86_64 host
   sudo cp ssh-cert-signer-amd64.eif /usr/share/cerberus/ssh-cert-signer.eif
   # aarch64 host
   sudo cp ssh-cert-signer-arm64.eif /usr/share/cerberus/ssh-cert-signer.eif
   ```
   By default the EIF is not bundled because it carries the KMS-encrypted CA key — see the note under [RPM Packaging](#rpm-packaging).
5. Start the services:
   ```bash
   sudo systemctl enable --now cerberus-signer
   sudo systemctl enable --now cerberus-api
   ```
6. **Optional but recommended:** install and enable `cerberus-vsock-watch` (see [Security Considerations](#security-considerations)):
   ```bash
   sudo dnf install cerberus-vsock-watch-*.rpm
   sudo augenrules --load   # picks up the packaged auditd rule
   sudo systemctl enable --now cerberus-vsock-watch
   ```

### Managing Services (RPM Install)

```bash
# API service
sudo systemctl start cerberus-api
sudo systemctl stop cerberus-api
sudo systemctl restart cerberus-api
journalctl -u cerberus-api -f

# Signer enclave
sudo systemctl start cerberus-signer      # launches enclave
sudo systemctl stop cerberus-signer       # terminates enclave
sudo systemctl restart cerberus-signer    # terminate + relaunch
sudo /usr/libexec/cerberus/run-enclave.sh status
```

### Sysconfig Reference

Environment variables are managed via sysconfig files rather than inline in the systemd unit.

**`/etc/sysconfig/cerberus-api`**: `CONFIG_PATH`, `AWS_REGION`, `KMS_POLICY_CANARY_PATH` (optional), `CERBERUS_SIGNER_ENDPOINT` (optional), `DEBUG`, `CERBERUS_VSOCK_WATCH_LSM_STATUS_FILE` (optional; where it reads vsock-watch's LSM gate mode — see [Preventive LSM gate prerequisites](#preventive-lsm-gate-prerequisites)) (the keytab path is set in `config.yaml` via `keytab_path`, not here)

**`/etc/sysconfig/cerberus-signer`**: `EIF_PATH`, `ENCLAVE_CID`, `ENCLAVE_CPU_COUNT`, `ENCLAVE_MEMORY_MIB`, `ENCLAVE_DEBUG` (the older `ARCH` variable was removed; `EIF_PATH` is now a single arch-less path — `/usr/share/cerberus/ssh-cert-signer.eif` — that operators populate post-install by renaming the per-arch build output)

**`/etc/sysconfig/cerberus-vsock-watch`** (optional package): `CERBERUS_VSOCK_WATCH_EXE_PATH`, `_USERNAME`, `_UNIT` (the expected `ssh-cert-api` identity), `_AUDIT_LOG`, `_WEBHOOK_URL` (a Slack Incoming Webhook URL is auto-detected and formatted correctly), `_WEBHOOK_FORMAT` (force `slack` or `generic`), `_HEARTBEAT_URL`, `_HEARTBEAT_INTERVAL`, `_TAMPER_CHECK_INTERVAL`, `_DISABLE_EBPF`, `_BLOCK` — plus the preventive LSM gate's `_LSM_MONITOR`, `_LSM_ENFORCE` (requires `_LSM_MONITOR` also be set — a hard startup error otherwise; see [Preventive LSM gate prerequisites](#preventive-lsm-gate-prerequisites) below), `_API_SLICE` (the dedicated systemd slice the LSM gate pins its cgroup-ancestry check against; defaults to `<unit base name>.slice` derived from `_UNIT`), `_LSM_ENFORCE_STATE_FILE`, `_LSM_STATUS_FILE` (where the gate's effective mode is published for `cerberus-api`), `_LSM_POLL_INTERVAL` (`docs/vsock-connect-detection.md` §4.6)

#### Preventive LSM gate prerequisites

**Until `--lsm-enforce` is on, any local account can reach the enclave.** The enclave signs whatever arrives on its
VSOCK port and cannot tell `ssh-cert-api` from any other process, so on a host without the gate in enforce mode an
unprivileged local user can connect to CID 16 port 5000 and obtain a certificate for any principal, bypassing
Kerberos, Casbin and the rate limiter (`docs/THREAT-MODEL.md` `SIGN-1`). The detectors and `--lsm-monitor` alert on
that connect; only `--lsm-enforce` denies it. Both services warn at startup while that is the case:

| Event | Logged by | When |
|---|---|---|
| `vsockwatch.lsm.unenforced` (Warn) | `cerberus-vsock-watch` | `--lsm-enforce` is off |
| `startup.vsock_unenforced` (Warn) | `cerberus-api`, after the CA key load | `/run/cerberus-vsock-watch/lsm-status` is missing or does not say `enforce` |
| `startup.vsock_enforced` (Info) | `cerberus-api` | the status file says `enforce` |

`cerberus-vsock-watch` writes that status file itself — `enforce`, `monitor` or `off` — and updates it when the runtime
toggle changes the mode; it says `enforce` only once the gate is attached with its API-slice policy in place. The file
lives in vsock-watch's `RuntimeDirectory`, so it disappears when that service stops. The directory is mode `0755` so
`cerberus-api` can read it; vsock-watch ignores (and logs `vsockwatch.lsm.enforce_state_file.insecure` for) an
`lsm-enforce` toggle file that is group- or world-writable, so the wider directory mode cannot let another account
switch enforcement off.

`--lsm-monitor`/`--lsm-enforce` (docs/vsock-connect-detection.md §4.6) need real kernel support beyond what the
tracepoint detectors require — check before enabling either flag:

```bash
# CONFIG_BPF_LSM must be built in:
grep CONFIG_BPF_LSM /boot/config-$(uname -r)
# "bpf" must be among the ACTIVE LSMs (not just compiled in):
cat /sys/kernel/security/lsm
```

If `bpf` is missing from the active LSM list, it must be **appended to** the kernel's `lsm=` boot parameter —
**never replace it outright**: `lsm=bpf` alone silently drops every other active LSM (SELinux, AppArmor), which
is a materially worse outcome than not having this feature. Append it in your bootloader config (e.g.
`lsm=selinux,bpf` on an SELinux host) and reboot.

**`Slice=` packaging requirement.** The LSM gate's cgroup-ancestry check is pinned against a dedicated systemd
slice, not `ssh-cert-api`'s own leaf cgroup (which systemd destroys and recreates on every
`cerberus-api.service` restart). The packaged `cerberus-api.service` sets `Slice=cerberus-api.slice`
exclusively for this purpose — **never add another unit to this slice**, since sharing it weakens the check
back toward "any process in this slice." A manual, non-RPM/deb/Arch deployment must add the equivalent
`Slice=cerberus-api.slice` directive to its own `cerberus-api.service` before `--lsm-enforce` can be trusted;
after adding it, `systemctl daemon-reload && systemctl restart cerberus-api` once to move the running service
into the new slice.

**`--api-slice` flag.** `cerberus-vsock-watch` names the slice to pin against via `--api-slice`
(`CERBERUS_VSOCK_WATCH_API_SLICE`), defaulting to `<unit base name>.slice` derived from `--unit`/`_UNIT` (e.g.
`cerberus-api.service` → `cerberus-api.slice`) — the same name the packaged unit sets via `Slice=`. Override it
only if your `Slice=` directive uses a different name.

**`--lsm-enforce` requires `--lsm-monitor` — restore the monitor-first practice.** `validateLSMFlags` refuses
`--lsm-enforce` at startup unless `--lsm-monitor` is also set. Before enabling `--lsm-enforce` in production:
run `--lsm-monitor` alone across a real `cerberus-api.service` restart and confirm it logs cleanly (no
`vsock_lsm_block` alerts naming `ssh-cert-api`'s own exe), then verify the deny path itself on real target
hardware with `verify-vsock-watch-hardware.sh`:

```bash
sudo ./verify-vsock-watch-hardware.sh lsm-kernel-support
sudo ./verify-vsock-watch-hardware.sh lsm-monitor
sudo ./verify-vsock-watch-hardware.sh lsm-enforce         # confirms a cgroup-mismatched connect() is denied
sudo ./verify-vsock-watch-hardware.sh lsm-restart-chaos   # confirms a cerberus-api.service restart is NOT denied
```

`lsm-restart-chaos` is the check that originally caught the restart race this section used to document as a
disabling condition for `--lsm-enforce` — it now exercises the dedicated-slice fix end to end and is expected
to pass cleanly (zero denials of `ssh-cert-api`'s own exe across multiple restarts), not merely skip. See
`docs/vsock-connect-detection.md` §4.6 for the full mechanism and history.

### Versioning

The RPM version is read from the `VERSION` file in the project root. Bump it before building a release:

```bash
echo "1.0.0" > VERSION
```

### Arch Linux packages

The repo also ships Arch Linux packaging in [`packaging/arch/`](../packaging/arch/) — a `makepkg` split package mirroring the RPM: `cerberus-api`, `cerberus-signer`, `cerberus-client`, and the conditional `cerberus-signer-eif`. Build it as a **regular user** (`makepkg` refuses to run as root), with `base-devel` and `go` installed:

```bash
./packaging/arch/build-arch.sh                                   # → ./archbuild/*.pkg.tar.zst
./packaging/arch/build-arch.sh --eif ssh-cert-signer/ssh-cert-signer-amd64.eif   # or let CA material auto-detect
sudo pacman -U ./archbuild/cerberus-client-*.pkg.tar.zst
```

`build-arch.sh` stages the same source-tarball snapshot as `build-rpm.sh` and pins `pkgver` from `VERSION`. The Arch packages follow Arch/systemd conventions: service env files live in `/etc/conf.d/` (not `/etc/sysconfig/`), the enclave wrapper is at `/usr/lib/cerberus/run-enclave.sh`, and the `cerberus` user plus `/var/log/cerberus` are created declaratively via `sysusers.d`/`tmpfiles.d` (pacman hooks) rather than a scriptlet. The `cerberus-signer-eif` package carries per-deployment CA key material — the same distribution caveat as the RPM applies. See [`packaging/arch/README.md`](../packaging/arch/README.md).

### Debian / Ubuntu packages

The repo also ships Debian packaging in [`packaging/debian/`](../packaging/debian/) — a `debhelper` multi-binary source package mirroring the RPM: `cerberus-api`, `cerberus-signer`, `cerberus-client` (`Architecture: amd64 arm64`), and the conditional `cerberus-signer-eif` (built under the `pkg.cerberus.eif` build profile). Build it with `build-essential debhelper dpkg-dev fakeroot` installed and Go ≥ 1.24 on PATH (bookworm's `golang-go` is too old; the build fetches the toolchain `go.mod` pins), plus `rsync` if the tree is not a usable git work tree — an exported tarball, or a git worktree whose `.git` the build cannot follow — since that is the fallback for staging the source snapshot:

```bash
./packaging/debian/build-deb.sh                                    # → ./debbuild/*.deb
./packaging/debian/build-deb.sh --eif ssh-cert-signer/ssh-cert-signer-amd64.eif   # or let CA material auto-detect
sudo apt install ./debbuild/cerberus-client_*.deb
```

`build-deb.sh` stages the same source snapshot as `build-rpm.sh` and pins the `debian/changelog` version from `VERSION` (`3.0 (native)` format, so no orig tarball). The Debian packages follow Debian/systemd conventions: service env files live in `/etc/default/` (not `/etc/sysconfig/`), the enclave wrapper is `/usr/lib/cerberus/run-enclave.sh`, files under `/etc` are dpkg conffiles, and the `cerberus` user plus `/var/log/cerberus` are created via `sysusers.d`/`tmpfiles.d` (needs debhelper ≥ 13.6, i.e. Debian 12 / Ubuntu 22.04+). Units are installed **without** being enabled/started (they need site config and a Nitro host). The `cerberus-signer-eif` package carries per-deployment CA key material — same distribution caveat as the RPM. See [`packaging/debian/README.md`](../packaging/debian/README.md).

---

## Deployment

### Option A: RPM Install (Recommended)

See [RPM Packaging](#rpm-packaging) above. After installing the RPMs, follow the [Post-Install Setup](#post-install-setup-rpm) steps.

### Option B: Manual Deployment

#### Step 1: Prepare the EC2 Instance

1. Launch a Nitro-capable EC2 instance with Nitro Enclaves enabled.
2. Attach an IAM role with KMS Decrypt permissions.
3. Install `nitro-cli` and allocate enclave resources:
   ```bash
   # Amazon Linux 2023 / RHEL 9+ / Fedora
   sudo dnf install aws-nitro-enclaves-cli

   # All distributions
   sudo systemctl enable nitro-enclaves-allocator
   sudo systemctl start nitro-enclaves-allocator
   ```
4. Configure enclave allocator (e.g., `/etc/nitro_enclaves/allocator.yaml`):
   ```yaml
   memory_mib: 1024
   cpu_count: 1
   ```

#### Step 2: Deploy the Signer (Enclave)

1. Copy the EIF file to the instance:
   ```bash
   scp ssh-cert-signer/ssh-cert-signer-amd64.eif ec2-user@host:/opt/cerberus/
   ```
2. Copy the encrypted CA key:
   ```bash
   scp ca_key.enc ec2-user@host:/opt/cerberus/
   ```
3. Launch the enclave:
   ```bash
   nitro-cli run-enclave \
     --cpu-count 1 \
     --memory 1024 \
     --eif-path /opt/cerberus/ssh-cert-signer-amd64.eif \
     --enclave-cid 16
   ```
4. Verify the enclave is running:
   ```bash
   nitro-cli describe-enclaves
   ```

#### Step 3: Deploy the API Service

1. Copy the binary and configuration:
   ```bash
   scp ssh-cert-api/ssh-cert-api.amd64 ec2-user@host:/opt/cerberus/ssh-cert-api
   scp ssh-cert-api/configs/config.yaml ec2-user@host:/opt/cerberus/config.yaml
   ```
2. Place TLS certificate and key:
   ```bash
   scp cert.pem key.pem ec2-user@host:/opt/cerberus/
   ssh ec2-user@host chmod 600 /opt/cerberus/key.pem   # owner-only, owned by the user running the API
   ```
3. Place the Kerberos keytab:
   ```bash
   scp krb5.keytab ec2-user@host:/etc/cerberus/krb5.keytab
   ```
4. Start the API service:
   ```bash
   CONFIG_PATH=/opt/cerberus/config.yaml \
   AWS_REGION=us-east-1 \
   /opt/cerberus/ssh-cert-api
   ```

#### Step 4: Verify End-to-End

```bash
# Health check (no auth required)
curl -k https://localhost:8443/health
# Expected: {"status":"healthy"}

# Sign a key (requires Kerberos ticket)
kinit user@REALM.COM
curl -k --negotiate -u : \
  -X POST https://localhost:8443/sign \
  -H "Content-Type: application/json" \
  -d '{"ssh_key": "ssh-rsa AAAA...", "principals": ["ec2-user"]}'
```

#### Systemd Service (Manual Install)

If deploying manually (without RPM), create systemd units. See `packaging/rpm/cerberus-api.service` and `packaging/rpm/cerberus-signer.service` as templates, or install the RPMs which handle this automatically.

---

## Running Locally

For local development (without a Nitro Enclave):

```bash
# Generate self-signed TLS certs
make -C ssh-cert-api tls-certs

# Start the API service
make run-api
```

The API will start on `:8443` with auto-generated TLS certificates. Without an enclave, signing requests will fail, but health checks and auth flows can be tested.

### Debug Mode

Enable verbose logging by setting `DEBUG=true`:

```bash
DEBUG=true CONFIG_PATH=configs/config.yaml ./ssh-cert-api
```

### Running the Enclave in Debug Mode

On a Nitro-capable instance:

```bash
make run-enclave-debug              # AMD64 (default)
make run-enclave-debug ARCH=arm64   # ARM64
```

This launches the enclave with `--debug-mode --attach-console` for live log output.

---

## Health Checks & Monitoring

### Health Endpoint

```
GET /health
```

- **No authentication required.**
- Reflects the cached result of a background enclave probe — a `HealthMonitor` goroutine pings the signer every 5 seconds (2-second probe timeout) and the handler reads the most recent snapshot. The request path **never** opens a VSOCK connection.
- Returns HTTP 200 with `{"status": "healthy"}` when the most recent probe succeeded and the signer reports a loaded CA key.
- Returns HTTP 503 with a JSON body of `{"status": "unhealthy", "reason": "..."}` for these failure modes:
  - `"starting up"` — no probe has completed yet.
  - `"health check stale"` — the cached snapshot is older than 30 seconds (the monitor goroutine is likely stuck or the enclave is unreachable).
  - `"enclave unreachable"` — the last probe failed (VSOCK dial error, timeout, or signer side closed).
  - `"signer not loaded"` — the enclave is reachable but reports the CA key isn't loaded yet.
- The caching exists because the signer caps in-flight VSOCK connections at 32 (a shared semaphore covering `/sign` and health probes). Inline `/health` probing would let unauthenticated callers starve signing capacity, so **don't replace this with on-demand probing**.
- When LDAP RBAC is configured, the response body gains an `ldap` array with one entry per backend:
  ```json
  {
    "status": "healthy",
    "ldap": [
      { "name": "corp-ad", "healthy": true,  "last_checked": "2026-05-27T15:04:00Z" },
      { "name": "corp-openldap", "healthy": false, "last_checked": "...", "last_error": "ldap: connection refused" }
    ]
  }
  ```
  Per-backend status is **advisory** — the top-level `status` stays gated on the enclave staleness path so that a transient LDAP outage cannot stop static-only certificate issuance. Alert on `ldap[].healthy` separately (or scrape `cerberus_ldap_backend_up{backend="..."}` from `/metrics`).

### Policy Endpoint

```
GET /policy
```

- **Authentication required** — the same Kerberos/SPNEGO or OIDC bearer as `/sign`. **Not** subject to the per-principal
  sign rate limiter, and it never touches the enclave.
- Returns HTTP 200 with `{"policy_fingerprint": "<64 hex chars>"}`: a SHA-256 over the authorization policy the running
  process loaded: `groups`, `strip_realms`, `self_principal`, and the settings that decide which groups an identity
  resolves to. With `oauth.enabled`, that is `oauth.realm`, `username_claim` and `groups_claim`. For each `ldap:` backend,
  it is `name`, `realms`, `user_base_dn`, `user_filter` and `group_membership_attr`. Keytab, TLS, listen address, LDAP
  `url`/`srv`/`tls_mode`/`bind`/`tls`/timeouts/cache TTLs and the OAuth issuer, audiences, algorithms, leeway and HTTP
  timeout are excluded, so the value carries nothing secret-derived and does not change on unrelated edits. A config
  with neither `oauth:` nor `ldap:` hashes exactly as it did before these fields were covered. The same value is returned on every
  successful `/sign` response and logged at startup as `startup.policy_fingerprint`.
- Purpose: `cssh` records the fingerprint beside each cached certificate and, before reusing one, compares it with this
  endpoint's value. Any authorization-policy change (which requires a restart) therefore makes every honest client
  re-sign on its next invocation instead of riding out the old certificate's validity window — see
  [Role principals with Cerberus principal mapping](#role-principals-with-cerberus-principal-mapping). A client without a
  usable credential, or talking to a server that predates this endpoint, keeps the old behaviour (reuse until expiry).
- Roll every API instance to a new configuration together. While instances with different policies sit behind one
  load balancer, a client may see alternating fingerprints and re-sign on consecutive calls (bounded by the per-principal
  rate limiter) until the roll-out completes.

### Metrics Endpoint

```
GET /metrics
```

- **No authentication required.** Standard Prometheus exposition format from `promhttp.Handler()`.
- Exposes `cerberus_sign_*` and `cerberus_enclave_errors_total` (request-path counters), plus the enclave-resource series populated by the background poller in `EnclaveMetricsCollector`:
  - `cerberus_sign_requests_total` carries an `outcome` label. The key-validation outcomes are `invalid_key` (malformed key, options, extra lines before or after the key, or leading/trailing blanks; HTTP 400 `Invalid SSH key`) and `key_not_approved` (a well-formed key outside the CNSA 1.0 key policy; HTTP 400 `SSH key not accepted: ...`). A sustained `key_not_approved` rate means clients still send Ed25519, ECDSA P-256 or RSA-2048 keys.
  - `cerberus_enclave_cpu_seconds_total{mode="user|nice|system|idle|iowait|irq|softirq"}` - counter, seconds.
  - `cerberus_enclave_memory_bytes{type="total|available|free|buffers|cached"}` - gauge, bytes.
  - `cerberus_enclave_metrics_scrape_errors_total` - counter; increments on every failed VSOCK probe.
  - `cerberus_enclave_metrics_last_scrape_timestamp_seconds` - gauge; **0 until the first successful probe**, otherwise the Unix timestamp of the most recent success. use `time() - cerberus_enclave_metrics_last_scrape_timestamp_seconds > 60` as a staleness alert; this fires from process start until the first successful poll, which is the desired behavior.
  - **Network exposure**: like `/health`, this endpoint is unauthenticated by design so Prometheus can scrape without Kerberos. Unlike `/health`, the response now includes enclave-internal CPU and memory pressure data, which can be a useful side-channel signal to an attacker probing for OOM-triggering inputs or covert-channel timing. **Restrict `/metrics` to the Prometheus scraper subnet via security groups, ALB listener rules, or an in-service IP allow-list** - do not rely on obscurity.
  - Tune the poll cadence with `ENCLAVE_METRICS_INTERVAL` (Go duration, default `15s`, minimum `1s`). The poller probe-times-out at 2s per call; failed polls leave the previous snapshot in place, so dashboards see stale-but-monotonic counters until the enclave recovers.

### Plain-HTTP Observability Listener

`/health` and `/metrics` are always served on the HTTPS listener. For scrapers and load balancers that cannot present
the CA's TLS trust, an optional second listener serves those two paths over plain HTTP. It is **disabled by default**.

```yaml
observability_http:
  enabled: true
  bind: "127.0.0.1"   # default; an IP literal, not a hostname
  port: 9109          # default; must differ from the port in `listen`
```

- **Only `/health` and `/metrics` are routed.** `/sign` and `/policy` are absent from this listener's mux entirely, so
  pointing a client at it can never put a Kerberos ticket or an OIDC bearer token on the wire in cleartext. This is
  enforced by construction (a separate `http.ServeMux`, not the main router with routes filtered) and covered by
  `TestObservabilityRouter_DoesNotExposeSigningRoutes`.
- **`bind` defaults to loopback, not all interfaces.** Enabling the listener does not, by itself, publish metrics to the
  network. To let a remote Prometheus scrape it, set `bind: "0.0.0.0"` deliberately — which logs
  `config.observability_http.exposed` at WARN on every start, because `/metrics` is unauthenticated and carries request
  volumes, timing, and enclave CPU/memory pressure. Pair it with a security group or ALB listener rule admitting only
  the scraper subnet; the service enforces no source check. See [Metrics Endpoint](#metrics-endpoint).
- **A port equal to the one in `listen` is rejected at config load**, rather than surfacing as an opaque "address
  already in use" from whichever listener loses the startup race.
- The listener drains on SIGTERM alongside the HTTPS one. It carries no in-flight work worth preserving, so a failure
  closing it never masks an error draining the signing listener.

Verify after enabling:

```bash
curl -s http://127.0.0.1:9109/health | jq .status
curl -s http://127.0.0.1:9109/metrics | head -5
# must 404 — signing is never reachable over cleartext:
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:9109/sign
```

### Monitoring Recommendations

| Check                    | Method                                                                                                                                                                                                       | Frequency |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------- |
| API + enclave health     | `GET /health` → HTTP 200 (`status: healthy`); 503 includes a `reason` field — see [Health Endpoint](#health-endpoint)                                                                                        | Every 30s |
| Enclave resource metrics | `GET /metrics`; alert on `time() - cerberus_enclave_metrics_last_scrape_timestamp_seconds > 60` and on rate (`cerberus_enclave_metrics_scrape_errors_total`) > 0 - see [Metrics Endpoint](#metrics-endpoint) | Every 15s |
| Enclave process running  | `nitro-cli describe-enclaves` → State = RUNNING                                                                                                                                                              | Every 60s |
| End-to-end signing       | Test sign request with a service account                                                                                                                                                                     | Every 5m  |
| TLS certificate expiry   | Check cert NotAfter date                                                                                                                                                                                     | Daily     |
| Kerberos keytab validity | `klist -k /etc/krb5.keytab`                                                                                                                                                                                  | Daily     |
| KMS key accessibility    | `aws kms describe-key`                                                                                                                                                                                       | Every 5m  |
| Disk space               | Standard OS monitoring                                                                                                                                                                                       | Every 5m  |

### Key Log Messages

**Startup (API):**
```
Starting SSH Certificate API...
Loading CA key into enclave (host-mediated attested KMS decrypt)...
Enclave CA key loaded successfully
```

**Successful signing:**
```
Signing request from user: alice@REALM.COM
Successfully signed SSH key ID: alice@REALM.COM
```

**Failures:**
```
Signing failed: <error details>
```

**Key policy events:**

| Event | Level | Service | Meaning |
|---|---|---|---|
| `sign.key.not_approved` | Info | API | A `/sign` request carried a well-formed key outside CNSA 1.0 (`principal`, `key`, `remote_addr`); answered 400 before authorization |
| `loadkey.ca_key.not_approved` | Warn | enclave | The CA key is outside CNSA 1.0 (`key_type`, `error`); logged at every load, the key still loads. See [Rotating the CA key to ECDSA P-384](#rotating-the-ca-key-to-ecdsa-p-384) |
| `startup.tls_cert.not_approved` | Warn | API | The TLS certificate key is not ECDSA P-384/P-521 or RSA >= 3072 bits (`cert`, `key`, `error`); warning only, the listener still starts |

**Debug mode** (`DEBUG=true`) adds verbose output including VSOCK communication details. AWS credentials are not sent to the enclave; the host uses its EC2 instance role directly for the KMS call, so there is nothing to redact on the wire.

---

## Operational Procedures

### Rotating the CA Key

Because `ca_key.enc` (and `ca_key.pub`, the integrity pin) are baked into the EIF at Docker build time (the signer Dockerfile `COPY`s both into the image), CA-key rotation **always requires rebuilding the EIF**. This in turn changes PCR0, so attestation-based KMS policies must be updated before the new enclave can decrypt.

> **Before you begin — the CA key material is protected against accidental loss.** `make encrypt-ca-key` **refuses to run** if `ca_key`, `ca_key.pub`, or `ca_key.enc` already exist, and `make clean` never deletes them. Rotation is therefore a deliberate act: first remove the old material with `make -C ssh-cert-signer clean-ca-key` (or `rm -f ca_key ca_key.pub ca_key.enc`). Do this only when you truly intend to rotate — the new CA will not be trusted by any SSH server until you re-distribute the new `ca_key.pub` (step 7). The manual `ssh-keygen` in step 1 will also prompt before overwriting an existing `ca_key`; never overwrite a key you have not deliberately rotated.

> **Do the generate + encrypt on a trusted, single-tenant host, in a RAM-backed directory.** `/dev/shm` is tmpfs on Linux, so the plaintext CA key never touches durable storage — `shred` is not a guaranteed erase on SSD, copy-on-write, or journaled filesystems, so keeping the plaintext off disk entirely is the stronger control. `make -C ssh-cert-signer encrypt-ca-key KMS_KEY_ARN=...` does steps 1–3 below in one RAM-backed step (with a fallback where `/dev/shm` is unavailable).

1. Generate a new SSH CA key pair into a RAM-backed working directory:
   ```bash
   work=$(mktemp -d -p /dev/shm cerberus-ca.XXXXXX)
   ssh-keygen -t ecdsa -b 384 -f "$work/ca_key" -N ""
   ```
2. Encrypt the private key with KMS, then move only the two safe artifacts (encrypted `ca_key.enc`, public `ca_key.pub`) into the current directory:
   ```bash
   aws kms encrypt \
     --key-id alias/cerberus-ca-key \
     --plaintext "fileb://$work/ca_key" \
     --output text --query CiphertextBlob | base64 -d > ca_key.enc
   cp "$work/ca_key.pub" ./ca_key.pub
   ```
3. Wipe the RAM-backed plaintext and working directory:
   ```bash
   shred -u "$work/ca_key" 2>/dev/null; rm -rf "$work"
   ```
4. Place the encrypted key **and the public key** into the build context and rebuild the EIF. The Dockerfile bakes `ca_key.pub` in as the `CA_PUBLIC_KEY_PATH` pin, so both files must be present (the `eif-*` targets refuse to build otherwise):
   ```bash
   cp ca_key.enc ca_key.pub ssh-cert-signer/
   make eif-amd64       # or eif-arm64
   ```
5. Update the KMS key policy with the new PCR0 from `ssh-cert-signer/pcr-manifest-<arch>.json` if you are using attestation-based conditions. Apply this **before** deploying the new EIF, or the new enclave will fail KMS Decrypt.
6. Copy the new EIF to the host (e.g. `/usr/share/cerberus/` for RPM installs, `/opt/cerberus/` for manual installs).
7. Distribute the new `ca_key.pub` to all SSH servers that trust the CA.
8. Restart the enclave (`sudo systemctl restart cerberus-signer` for RPM installs, or follow [Restarting the Enclave](#restarting-the-enclave)). The signer loads the key at startup.

### Rotating the CA key to ECDSA P-384

Use this to move an existing deployment from an Ed25519 (or otherwise non-CNSA 1.0) CA to ECDSA P-384. The old CA still works until you switch, and sshd trusts whatever is in `TrustedUserCAKeys`, so run the old and new CA side by side for one certificate-validity window. The enclave logs `loadkey.ca_key.not_approved` at every load while the CA key is outside CNSA 1.0, so that line is also how you find deployments that still need this.

1. Keep a copy of the current `ssh-cert-signer/ca_key.pub` somewhere safe. You need it for the overlap, and `make clean-ca-key` deletes it.
2. Remove the old material and generate the new key in one step each:
   ```bash
   make -C ssh-cert-signer clean-ca-key
   make -C ssh-cert-signer encrypt-ca-key KMS_KEY_ARN=arn:aws:kms:region:account:key/key-id
   ```
   `encrypt-ca-key` generates an ECDSA P-384 key in a RAM-backed directory, encrypts it with KMS to `ca_key.enc`, and keeps the new `ca_key.pub`.
3. Add the **new** `ca_key.pub` to every sshd's `TrustedUserCAKeys` file **alongside** the old one (one key per line), and reload sshd. Do this before the switch, or users are locked out the moment the new CA signs.
4. Rebuild the EIF (`make eif-amd64` or `make eif-arm64`); it bakes in the new `ca_key.enc` and the new `ca_key.pub` pin. If the KMS key policy is conditioned on PCR0, update it from `ssh-cert-signer/pcr-manifest-<arch>.json` **before** deploying (see [Updating the EIF](#updating-the-eif-enclave-image)).
5. Deploy the new EIF, then restart the signer and the API in that order (`sudo systemctl restart cerberus-signer && sudo systemctl restart cerberus-api` on RPM installs, or follow [Restarting the Enclave](#restarting-the-enclave)).
6. Verify:
   - `loadkey.ca_key.not_approved` is no longer logged by the signer.
   - A freshly issued certificate shows an ECDSA CA: `ssh-keygen -L -f <cert>` prints `Signing CA: ECDSA SHA256:... (using ecdsa-sha2-nistp384)`. `ssh-keygen -l -f ca_key.pub` on the distributed key shows 384 bits and `(ECDSA)`.
7. Open `cerberus-session` sessions cannot renew across the switch, because renewal requires the same CA key. Users re-run `cssh`. Certificates signed by the old CA stay valid until they expire.
8. After the longest configured certificate validity has elapsed since the switch, remove the old CA line from every `TrustedUserCAKeys`.

### TLS private key permissions

The API refuses to start (`Refusing to start: tls_key <path> has insecure permissions ...`) when the file named by `tls_key` is readable or writable by group or others, exactly as it does for the keytab. Whoever can read that key can impersonate the API to every client. Required: owned by the service user (`cerberus` in the packaged units), mode `0600` or `0400`.

**Upgrade note:** earlier releases did not check this file. A deployment whose key is group-readable (for example `0640`, `root:cerberus`) stops starting after the upgrade until it is tightened: `sudo chown cerberus:cerberus <tls_key>; sudo chmod 600 <tls_key>`. `make -C ssh-cert-api tls-certs` already writes the key `0600`.

### Rotating the TLS Certificate

1. Obtain a new TLS certificate and key.
2. Replace the files at the paths specified in `config.yaml` (`tls_cert`, `tls_key`). The new key must be owned by the service user with mode `0600` or `0400`, or the restart below fails. Use an ECDSA P-384/P-521 or RSA >= 3072 bit key; any other key still serves but logs `startup.tls_cert.not_approved`. `make -C ssh-cert-api tls-certs` makes a P-384 self-signed certificate for local runs.
3. Restart the API service:
   ```bash
   sudo systemctl restart cerberus-api
   ```

### Rotating the Kerberos Keytab

1. Generate a new keytab from your KDC/Active Directory.
2. Replace the keytab at the path specified in `config.yaml` (`keytab_path`).
3. Restart the API service:
   ```bash
   sudo systemctl restart cerberus-api
   ```

### Adding or Removing Users

1. Edit `config.yaml` to add/remove principals from the appropriate group's `members` list.
2. Restart the API service to pick up the changes:
   ```bash
   sudo systemctl restart cerberus-api
   ```

### Managing LDAP RBAC

If a Cerberus group is LDAP-backed (`ldap_groups:` instead of `members:`), membership changes are made in the directory, not in `config.yaml`. The cache TTL configured per backend (default 60s, hard cap 10m) bounds how long a removed user can still authorize.

Operational notes:

- **Adding/removing users:** edit the LDAP group. No service restart required. The change takes effect within `cache_ttl` of the next authentication attempt for that user.
- **Binding groups to a backend:** an LDAP DN names no directory, so each `ldap_groups:` group is tied to the backend whose directory its DNs come from with `ldap_backend: <backend name>`. With exactly one backend it may be omitted. With two or more backends it is required on every `ldap_groups:` group, and `cerberus-api` refuses to start without it (the error names the group and lists the backends); an unknown backend name, or `ldap_backend` on a group without `ldap_groups`, is refused the same way. A group matches only users that backend resolved, so identical DNs in two directories (a dev directory cloned from prod) never cross over. **Upgrading a multi-backend deployment:** add `ldap_backend:` to every `ldap_groups:` group before restarting. Adding the field changes that group's policy fingerprint (clients re-sign once); configs that do not use it keep their existing fingerprint.
- **Adding a new LDAP backend or new Cerberus group binding:** edit `config.yaml` and restart `cerberus-api`. Backends are validated at startup; a misconfigured backend refuses to start the service (see [Troubleshooting](#authorization-failures)).
- **Rotating LDAP credentials:**
  - *Simple bind:* replace `/etc/cerberus/ldap.pw` (mode `0600`, owned by the service user) and `sudo systemctl restart cerberus-api`. The file is read once at startup; rotation requires a restart, the same model used by the Kerberos keytab.
  - *GSSAPI bind:* rotate the underlying keytab (see [Rotating the Kerberos Keytab](#rotating-the-kerberos-keytab)). GSSAPI bind reuses the API's keytab; the same restart picks up both.
  - *Anonymous bind:* no credentials to rotate.
- **Failure semantics:** LDAP-backed groups fail closed if the directory is unreachable — a `/sign` request from a user whose realm is covered by an unhealthy backend is denied (logged as `authz.ldap.error`). Static-only groups (`members:`) keep working through an LDAP outage. The top-level `/health` status does NOT flip red on LDAP failure (see [Health Endpoint](#health-endpoint)); alert on `ldap[].healthy` or the `cerberus_ldap_backend_up` gauge.
- **Disabling LDAP entirely:** delete the entire `ldap:` section from `config.yaml` and restart. Group definitions that still reference `ldap_groups:` will fail validation at startup, so either migrate them to `members:` or delete them at the same time.

#### LDAP server discovery via DNS SRV

A backend may replace its `url:` with an `srv:` block to discover servers from a
DNS SRV record (RFC 2782). The queried name is `_<service>._<proto>.<domain>`
(defaults `_ldap._tcp`), so AD variants are just a different `domain`
(e.g. `dc._msdcs.corp.example.com`). `url:` and `srv:` are mutually exclusive.

Because AD publishes LDAP SRV records on port 389, a required `tls_mode` selects
encryption on the SRV path: `ldaps` (implicit TLS), `starttls` (plaintext dial
upgraded in place), or `none` (plaintext — warned at startup for a
non-loopback domain). Discovered targets carry their own host and port and are
tried in RFC 2782 priority order with weighted selection within a tier; the
client fails over to the next target on a dial or bind failure. TLS certificate
validation and the GSSAPI SPN use each *discovered* host, not the SRV domain.

DNS chooses those hosts, so an SRV target is only used when it is `srv.domain`
or a subdomain of it (case-insensitive, trailing dot ignored; `evilcorp.example.com`
is not under `corp.example.com`). Other targets are dropped with a
`ldap.srv.target_rejected` warning, and if none remain the backend fails closed.
Note that the AD-style `dc._msdcs.corp.example.com` domain publishes targets such as
`dc1.corp.example.com`, which are not under `dc._msdcs.corp.example.com`: list the domain the
hosts really live in with `srv.allowed_target_domains: [corp.example.com]`. When
that list is set it replaces `srv.domain` as the bound. Whichever domain is the bound (`srv.domain`, or each `allowed_target_domains` entry) must have at least two labels: a bare `com` or `corp` would trust every host under it and is refused at config load. Always set `tls.ca_file`
on an `srv:` backend that uses TLS; without it the system's public CAs vouch for
the directory's identity and Cerberus warns at startup (`config.ldap.srv_system_roots`).
A `url:` must use the lower-case scheme `ldap://` or `ldaps://`; anything else,
including `LDAPS://`, is refused at config load.

SRV answers are cached for `srv.cache_ttl` (default 30s, cap 10m). Note: Go's
resolver does not expose the record's own DNS TTL, so this is a fixed bound, not
the wire TTL. If every discovered target is unreachable, the backend shows as
advisory-unhealthy in `/health` exactly like an unreachable `url:` backend.

### Restarting the Enclave

```bash
# Terminate the running enclave
nitro-cli terminate-enclave --all

# Relaunch
nitro-cli run-enclave \
  --cpu-count 1 \
  --memory 1024 \
  --eif-path /opt/cerberus/ssh-cert-signer-amd64.eif \
  --enclave-cid 16
```

After restarting the enclave, restart the API service as well (`sudo systemctl restart cerberus-api`). On startup the API performs the `BeginKeyLoad` / `CompleteKeyLoad` handshake: it reads `CA_KEY_FILE_PATH`, receives the enclave's NSM attestation document, calls `kms:Decrypt` with that document as `Recipient`, and sends the resulting `CiphertextForRecipient` to the enclave to install the CA signer. No manual intervention is required once both services are running.

### Updating the EIF (Enclave Image)

EIF builds can be done on any build host that has Go, Docker (with `buildx`), `nitro-cli`, and Python 3 installed — see [Software Dependencies](#software-dependencies). If you are rebuilding the EIF directly on the runtime EC2 instance using the shipped `/usr/share/cerberus/Dockerfile`, install Docker first (the `cerberus-signer` RPM does not require it): `sudo dnf install docker docker-buildx-plugin && sudo systemctl enable --now docker`.

1. Ensure `ssh-cert-signer/ca_key.enc` exists in the build context (see [Build Enclave Image Files (EIF)](#build-enclave-image-files-eif) for how to produce it).
2. Build a new EIF:
   ```bash
   make eif-amd64
   ```
3. Note the new PCR values from `ssh-cert-signer/pcr-manifest-amd64.json`.
4. If using attestation-based KMS policy, update the KMS key policy with the new PCR values **before** deploying the new EIF.
5. Copy the new EIF to the instance.
6. Terminate and relaunch the enclave (`sudo systemctl restart cerberus-signer` on RPM installs, or follow [Restarting the Enclave](#restarting-the-enclave)).

---

## Troubleshooting

### API Service Won't Start

| Symptom                                                                                     | Likely Cause                   | Resolution                                                                                                                                                                    |
| ------------------------------------------------------------------------------------------- | ------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `listen tcp :8443: bind: address already in use`                                            | Port conflict                  | Check `ss -tlnp \| grep 8443`, stop the conflicting process, or change `listen` in config.yaml                                                                                |
| `failed to load keytab`                                                                     | Keytab missing or unreadable   | Verify `keytab_path` in config.yaml, check file permissions (`chmod 600`)                                                                                                     |
| `failed to load TLS certificate`                                                            | Cert/key missing or mismatched | Verify paths in config.yaml, regenerate if needed                                                                                                                             |
| `Refusing to start: tls_key ... has insecure permissions` | The TLS private key is group- or world-accessible (checked at startup since the release after 0.18.1) | `chown` it to the service user and `chmod 600` (or `400`); see [TLS private key permissions](#tls-private-key-permissions) |
| `failed to parse config`                                                                    | YAML syntax error              | Validate YAML syntax: `python3 -c "import yaml; yaml.safe_load(open('config.yaml'))"`                                                                                         |
| `http2: TLSConfig.CipherSuites is missing an HTTP/2-required AES_128_GCM_SHA256 cipher ...` | cerberus-api 0.18.0 bug        | Upgrade to 0.18.1 or later, which serves HTTP/1.1 only. No configuration change avoids it: HTTP/2 over TLS 1.2 requires AES-128-GCM, which the CNSA 1.0 suite list leaves out |

### Enclave Won't Launch

| Symptom                    | Likely Cause                           | Resolution                                                                             |
| -------------------------- | -------------------------------------- | -------------------------------------------------------------------------------------- |
| `Insufficient resources`   | Not enough CPU/memory allocated        | Increase allocator settings in `/etc/nitro_enclaves/allocator.yaml`, restart allocator |
| `Enclave not supported`    | Instance type doesn't support enclaves | Use a Nitro-capable instance type (m5, c5, r5, etc.)                                   |
| `Failed to create enclave` | Enclave support not enabled            | Enable Nitro Enclaves on the instance (`aws ec2 modify-instance-attribute`)            |
| `CID already in use`       | Previous enclave still running         | Run `nitro-cli terminate-enclave --all`                                                |

### Signing Failures

| Error                                           | Likely Cause                         | Resolution                                                                                  |
| ----------------------------------------------- | ------------------------------------ | ------------------------------------------------------------------------------------------- |
| `CA signer is not initialized`                  | Enclave hasn't loaded the CA key yet | Check enclave logs; verify the host can reach KMS (outbound TCP 443) and the instance role has `kms:Decrypt` with the attestation-conditioned key policy |
| `failed to decrypt key with KMS`                | KMS permissions or PCR mismatch      | Verify IAM role has `kms:Decrypt`; check PCR values in KMS key policy match the running EIF |
| `validity duration exceeds maximum allowed 24h` | Requested validity too long          | Reduce `validity` in config.yaml to ≤ 24h                                                   |
| `failed to parse public key`                    | Malformed SSH public key in request  | Verify the key is a valid SSH public key (e.g., `ssh-keygen -l -f key.pub`)                 |
| `SSH key not accepted: ... is not an approved key` (HTTP 400, metric `key_not_approved`) | The submitted key is Ed25519, ECDSA P-256, RSA below 3072 bits, a FIDO security key (`sk-*`) or another type outside CNSA 1.0 | The user generates an approved key: `ssh-keygen -t ecdsa -b 384`. `cssh` does this on its own when `~/.ssh/id_ecdsa` is absent; one that points `CSSH_PUBKEY` at an old key must change it. `sign.key.not_approved` in the API log names who sends them |
| `Invalid SSH key` (HTTP 400, metric `invalid_key`) | The key is malformed, carries `authorized_keys` options, or is not exactly one line (junk or comment lines before it, further lines after it, leading/trailing blanks) | Send exactly one bare public key line (`ssh-keygen -l -f key.pub` must accept it) |
| `Signing failed` (HTTP 500)                     | Generic signing error                | Check API logs for details; enclave may be unresponsive                                     |

### Authentication Failures

| Error                                | Likely Cause                                      | Resolution                                                             |
| ------------------------------------ | ------------------------------------------------- | ---------------------------------------------------------------------- |
| `Authentication required` (HTTP 401) | Missing or invalid Kerberos ticket                | Run `kinit user@REALM.COM`; verify the keytab is valid with `klist -k` |
| `auth.failed` with `matching key not found in keytab. Looking for "HTTP/<host>"` | The client obtained a ticket for a different SPN than the keytab holds — typically the host's FQDN or a load-balancer name, while the keytab was exported for the service's canonical SPN | If the KDC issues both SPNs with one key (AD: SPNs on one account), set `service_principal: "HTTP/<keytab SPN>"` so that entry decrypts every ticket. Otherwise add the requested SPN to the keytab (`ktutil`/`ktpass`), or make clients target the canonical name (curl derives the SPN from the URL host; MIT krb5 may canonicalize it via DNS — see `dns_canonicalize_hostname` in `krb5.conf`). A bare hostname in `service_principal` is rejected at startup. |
| `Clock skew too great`               | Time difference between client and server > 5 min | Sync clocks with NTP: `chronyc tracking` or `ntpdate pool.ntp.org`     |
| `auth.kerberos.pac_name_mismatch` (HTTP 401) | The ticket's client name is not the account named in its PAC: the user ran `kinit` under another name for their account (for example a userPrincipalName whose first part differs from the account name), or the name was obtained through a look-alike account | Have the user `kinit` with the account name shown as `pac_name` in the log line. If the user did nothing unusual, investigate the account named by `pac_name`: someone holds a ticket that says `name` for it |
| `auth.kerberos.pac_missing` (HTTP 401) | A ticket from a realm listed in `require_pac_realms` carried no PAC | If the realm's KDC really issues no PAC (MIT, Heimdal), remove it from `require_pac_realms`. In an Active Directory realm, check that the service account does not have "do not require authorization data" set (`NO_AUTH_DATA_REQUIRED`); otherwise treat it as an attempt to avoid the PAC check |
| `auth.kerberos.name_refused` (HTTP 401) | The ticket's client name is multi-part (`host/x`, `user/admin`) or not of the ordinary principal type (`name_type` other than 1, for example an enterprise name) | Authenticate as a user or machine account under its one-part name. Service and instance principals cannot request certificates |
| `auth.kerberos.pac_not_required` at Warn, once per realm | Tickets from that realm carry a PAC, but the realm is not in `require_pac_realms`, so a ticket without one is accepted unchecked | Add the realm to `require_pac_realms` and restart the API |
| `auth.kerberos.parser_panic` at Warn | A malformed token made the Kerberos library panic; the request was refused with 401 and the service kept running | Nothing to fix on the host. Repeated lines from one `remote_addr` are probing; block the source at the network layer |

### Authorization Failures

| Error                                                                                                           | Likely Cause                                                                             | Resolution                                                                                                                                                                                                                                                                                                         |
| --------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `Not authorized for requested principals` (HTTP 403)                                                            | User's group doesn't allow the requested principals                                      | Check `allowed_principals` in the user's group config; `*` allows all                                                                                                                                                                                                                                              |
| User gets wrong permissions                                                                                     | User matches the wrong group                                                             | Groups are evaluated in **alphabetical order by group name** — the first group whose `allowed_principals` cover the entire request wins. YAML map order is irrelevant. To change the winner, rename groups (e.g., prefix with `a-`) or tighten `allowed_principals` so only the intended group matches the request.|
| Certificate carries a different principal than requested (requested `root`, `ssh-keygen -L` shows `global-root`)| The matched group maps that principal (`root: global-root` in `allowed_principals`)      | Expected — the mapped name is what the account's `AuthorizedPrincipalsFile` should list. If the *wrong* group's mapping won, groups are matched alphabetically: rename or split them.                                                                                                                              |
| HTTP 403 when requesting a mapping target directly (e.g. `--principals global-root`)                            | Mapping targets are not requestable; only the left-hand names in `allowed_principals` are| Request the left-hand name (`root`) and let the mapping issue the target, or add the target as a plain entry if it should be requestable on its own.                                                                                                                                                               |
| Startup fails: `allowed_principals maps '<name>' to $self, but self_principal is not enabled`                   | A group issues the caller's own uid but the block gating uid issuance is off             | Set `self_principal.enabled: true` and list the realms allowed to self-issue, or replace the `$self` target with a static name.                                                                                                                                                                                    |
| A user gets a shared role principal (or a 403) where you expected their own uid                                 | Their realm is not in `self_principal.realms`, or their uid is in `self_principal.deny`  | The `$self` group does not cover the request, so a later group (or nothing) does. Add the realm or drop the deny entry; `DEBUG=true` logs `authz.self_target.ineligible` with the group and requested name.                                                                                                        |
| User not found in any group                                                                                     | Principal not listed in any `members` list                                               | Add the user's full Kerberos principal (e.g., `user@REALM.COM`) to the appropriate group                                                                                                                                                                                                                           |
| HTTP 403 with `authz.ldap.error` in logs                                                                        | LDAP backend unreachable or denied bind                                                  | Check `cerberus_ldap_backend_up{backend="..."}` and the `ldap[]` array in `/health`. Fix the directory or credentials; if simple bind, verify `/etc/cerberus/ldap.pw` perms (`0600`) and contents. LDAP-backed groups fail closed by design — static groups (`members:`) are unaffected.                           |
| Service refuses to start with `ldap[...] initial probe failed`                                                  | Misconfigured LDAP backend at startup                                                    | Verify `url:`, `bind:` credentials, and TLS settings. The service is intentionally strict here: a misconfigured directory should not silently degrade — restart only succeeds once every configured backend completes its initial bind.                                                                            |
| `realm "..." claimed by both backends`                                                                          | Two LDAP backends list overlapping realms                                                | Make `realms:` disjoint across all `ldap:` entries. A Kerberos realm may map to at most one LDAP backend.                                                                                                                                                                                                          |

### VSOCK / KMS Issues

There is no longer a VSOCK KMS proxy. The host calls `kms:Decrypt` directly over its own network using the EC2 instance role; only the `CiphertextForRecipient` CMS envelope crosses VSOCK to the enclave.

| Symptom                                            | Likely Cause                                               | Resolution                                                                                                                                         |
| -------------------------------------------------- | ---------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| Signing requests timeout                           | Enclave not running or VSOCK misconfigured                 | `nitro-cli describe-enclaves` — verify state is RUNNING and CID is 16                                                                             |
| `connection refused` on VSOCK                      | Wrong CID or port                                          | Verify CID=16 and port=5000 match between host and enclave                                                                                         |
| `Failed to load CA key into enclave` at API start  | Host KMS Decrypt failed                                    | Check outbound HTTPS (443) to `kms.<region>.amazonaws.com`; verify the instance role has `kms:Decrypt` with the PCR0-conditioned attestation policy |
| `KMS AccessDenied` in API logs                     | Instance role lacks `kms:Decrypt` or PCR mismatch         | Confirm the key policy requires `kms:RecipientAttestation:ImageSha384` matching the running EIF's PCR0 (see `pcr-manifest-<arch>.json`); confirm the instance role is the calling principal in the policy |
| `CA key does not match pinned public key`          | Baked `ca_key.pub` does not match the decrypted `ca_key.enc` | The EIF's `ca_key.pub` and `ca_key.enc` are from different keypairs. Rebuild the EIF with a matched pair from a single `make encrypt-ca-key` run (the `CA_PUBLIC_KEY_PATH` pin is baked into the EIF, not host sysconfig). |
| `CA_PUBLIC_KEY_PATH is set but empty`             | The EIF sets the variable to a blank value (e.g. an `ENV` whose path expanded to nothing) | Fix the `Dockerfile` `ENV` to point at the baked `ca_key.pub`, or remove the variable entirely to opt out of the pin, then rebuild the EIF. |
| `keyload.canary.denied` (Info) at API start       | Healthy: a plain Decrypt of the canary was denied          | Nothing to do. The key policy refused a non-attested Decrypt and startup continued to `CompleteKeyLoad`. Reminder: this does not prove the PCR0 value is right (see [canary caveats](kms-attestation-policy.md#startup-check-kms-policy-canary)). |
| `keyload.canary.decrypted` (Error); API exits      | The key policy ALLOWS a non-attested `Decrypt`             | The host (or anything with its instance role) can decrypt the CA key in the clear. Nothing was sent to the enclave. Fix the key policy: remove any unconditioned `kms:Decrypt` grant and require `kms:RecipientAttestation:PCR0` (see `docs/kms-attestation-policy.md`); a development policy with no `Condition` triggers this by design. Treat the CA key as exposed if this policy was ever live in production. |
| `keyload.canary.inconclusive` (Error); API exits   | The canary Decrypt failed for a reason other than a policy denial | Read the `error` attribute. `IncorrectKeyException`: the canary was not encrypted under the CA key's CMK, so regenerate it with that key's ARN. Throttling / timeout / network: KMS was unreachable or busy, so the check could not run; fix connectivity and let systemd restart the service. No `KeyId` returned: unexpected KMS response, retry. Startup fails closed rather than skipping a check you asked for; unset `KMS_POLICY_CANARY_PATH` only if you deliberately want it off. |
| `keyload.canary.unattested_load` (Error); API exits | The enclave loaded the CA key itself (development build, no `/dev/nsm`), so a non-attested `Decrypt` succeeded | Production must run an attested EIF. On a development enclave, unset `KMS_POLICY_CANARY_PATH`. |
| `loadkey.ca_pubkey.unpinned` WARN in enclave logs | EIF built without `ca_key.pub` / `CA_PUBLIC_KEY_PATH`     | The packaged `Dockerfile` bakes the pin by default, so this should not appear for a standard build. If it does, the EIF was built without `ca_key.pub` (pin disabled) — rebuild with the public key present to enable the pin, or treat as benign if you intentionally opted out. |
| Intermittent VSOCK failures                        | Resource exhaustion in enclave                             | Check enclave memory allocation (1024 MB minimum recommended)                                                                                      |

### Network & Connectivity

| Symptom                     | Likely Cause                         | Resolution                                                                   |
| --------------------------- | ------------------------------------ | ---------------------------------------------------------------------------- |
| Can't reach API from client | Security group blocks port 8443      | Add inbound rule for TCP 8443                                                |
| KMS calls fail              | No outbound internet or VPC endpoint | Set up a KMS VPC endpoint or ensure NAT gateway for outbound HTTPS           |
| TLS handshake failure       | Certificate doesn't match hostname   | Regenerate cert with correct SAN/CN, or use `-k` (insecure) for testing only |
| TLS handshake failure from an older client (curl: `tls alert handshake failure`; API log: `http: TLS handshake error ... tls: no key exchanges supported by both client and server` or `... no cipher suite supported by both client and server`) | The listener offers only P-384 and the hybrid ML-KEM-1024 + P-384 key exchange; X25519, P-256 and the ML-KEM-768 hybrids are no longer offered, and TLS 1.2 is limited to `ECDHE-{ECDSA,RSA}-AES256-GCM-SHA384`. A client that offers only X25519/P-256, or only AES-128/ChaCha20 under TLS 1.2, cannot connect | Update the client's TLS library, or configure it to offer P-384 (for curl, `--curves P-384`). Go's default client, current curl/OpenSSL and browsers connect as is. The plain-HTTP observability listener is unaffected |
| `startup.tls_cert.not_approved` in the API log | The TLS certificate key is not ECDSA P-384/P-521 or RSA >= 3072 bits | Warning only. Reissue the certificate with an approved key (see [Rotating the TLS Certificate](#rotating-the-tls-certificate)) |
| `loadkey.ca_key.not_approved` in the signer log | The CA key is outside CNSA 1.0 (for example Ed25519) | The key still loads. Rotate with [Rotating the CA key to ECDSA P-384](#rotating-the-ca-key-to-ecdsa-p-384) |

### RPM Package Issues

| Symptom                                     | Likely Cause                                                                                                              | Resolution                                                                                                           |
| ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| `cerberus` user doesn't exist after install | `%pre` scriptlet failed                                                                                                   | Run `sudo useradd -r -g cerberus -d /etc/cerberus -s /sbin/nologin cerberus`                                         |
| Config overwritten on upgrade               | Config not marked `noreplace`                                                                                             | Reinstall; configs use `%config(noreplace)` so this should not happen                                                |
| Service won't start after RPM install       | Missing config.yaml                                                                                                       | Copy `/usr/share/cerberus/config.yaml.example` to `/etc/cerberus/config.yaml` and edit it                                  |
| `run-enclave.sh: EIF file not found`        | EIF not placed at `/usr/share/cerberus/ssh-cert-signer.eif` (the default RPM does not ship it — it bakes in the encrypted CA key) | Copy and rename the matching arch's EIF: `sudo cp ssh-cert-signer-amd64.eif /usr/share/cerberus/ssh-cert-signer.eif` — or install the optional `cerberus-signer-eif` package |
| `refusing to generate a new CA key … already exists` | `make encrypt-ca-key` guards against clobbering existing CA key material (`ca_key`/`ca_key.pub`/`ca_key.enc`) | Intended for a deliberate rotation only. Remove the old material first: `make -C ssh-cert-signer clean-ca-key`, then re-run |
| Permission denied on keytab                 | Not owned by `cerberus`                                                                                                   | `sudo chown cerberus:cerberus /etc/cerberus/krb5.keytab && sudo chmod 600 /etc/cerberus/krb5.keytab`                     |

### Diagnostic Commands

```bash
# Check enclave status
nitro-cli describe-enclaves

# View enclave console output (debug mode only)
nitro-cli console --enclave-id <enclave-id>

# Check API service logs (systemd)
journalctl -u cerberus-api -f

# Verify KMS access from the host
aws kms describe-key --key-id alias/cerberus-ca-key

# Verify Kerberos keytab
klist -k /etc/cerberus/krb5.keytab

# Test health endpoint
curl -k https://localhost:8443/health

# Test VSOCK connectivity (if socat is available)
socat - VSOCK-CONNECT:16:5000

# Check listening ports
ss -tlnp | grep 8443

# Check AWS credentials on the instance
curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/
```

---

## Security Considerations

### CA Key Protection

- The CA private key is **KMS-encrypted at rest** and only decrypted inside the Nitro Enclave.
- The plaintext key **never leaves the enclave** — it exists only in enclave memory.
- Use **attestation-based KMS policies** (PCR conditions) so only the specific enclave image can decrypt the key.
- **CRITICAL — KMS key policy requirement:** Because the host now holds `ca_key.enc` and calls `kms:Decrypt` itself, the KMS key policy **must** require a `kms:RecipientAttestation:ImageSha384` condition (PCR0) on every `Decrypt` action for the instance role. The policy must **not** grant the instance role any unconditioned `kms:Decrypt` — a compromised host that can call a plaintext Decrypt would read the CA private key. The calling principal (the instance IAM role) is unchanged from the previous design. See `docs/kms-attestation-policy.md` for the recommended policy template.
- **Protected against accidental loss/regeneration.** The public CA key must be trusted by every `sshd` (`TrustedUserCAKeys`), so regenerating the CA is expensive — do it only on suspected private-key compromise. The signer `Makefile` enforces this: `make encrypt-ca-key` **refuses** to overwrite an existing `ca_key`/`ca_key.pub`/`ca_key.enc`, and `make clean` never deletes them. Deliberate rotation requires an explicit `make -C ssh-cert-signer clean-ca-key` first (see [Rotating the CA Key](#rotating-the-ca-key)).
- **The `cerberus-signer-eif` RPM carries CA key material.** It is built automatically on a tree holding `ca_key.enc` + `ca_key.pub` (or explicitly with `build-rpm.sh --eif`; `--no-eif` opts out), and embeds the KMS-encrypted CA key and the PCR0-pinned public key. It is per-deployment and per-architecture — distribute it only over an operator-controlled channel, never a shared or public repository.

### Network Security

- The enclave has **no network access** — it makes no external calls. The host performs the attested `kms:Decrypt` on the enclave's behalf using its own EC2 instance role; only the resulting CMS envelope (already encrypted to the enclave's attestation public key) crosses VSOCK.
- The API listens on HTTPS only (TLS required).
- Restrict access to port 8443 via security groups to authorized networks.
- **`/metrics` and `/health` are intentionally unauthenticated** so Prometheus and load balancers can reach them without Kerberos tickets. Both expose information about enclave state — `/metrics` in particular surfaces enclave CPU/memory pressure (see [Metrics Endpoint](#metrics-endpoint)). **Restrict these paths to known-good source ranges at the network layer** (security group, ALB listener rule, or in-service IP allow-list); the application does not enforce a source check. This applies with more force if you enable the optional plain-HTTP listener (`observability_http`), which serves both paths unencrypted — see [Plain-HTTP Observability Listener](#plain-http-observability-listener).

### Authentication & Authorization

- All signing requests require **Kerberos/SPNEGO authentication**.
- Authorization is **group-based** with per-group certificate rules.
- Principals support **wildcard matching** — use carefully. A group with `allowed_principals: ["*"]` authorizes a user to request *any* principal, but the **issued certificate is always scoped to the principals the user requested** — or, for entries the group maps such as `root: global-root`, their configured targets — never the group's full `allowed_principals` list and never a literal `"*"`. Requesting `"*"` itself is rejected (it is meaningful only as a policy wildcard, not as a certificate principal).
- When a user is in multiple groups, the **first group alphabetically by name** whose `allowed_principals` cover the request wins. Reordering YAML keys won't change this — rename groups if you need a different winner.
- Per-principal rate limiting on `/sign` is on by default (`RATE_LIMIT_RPS=5`, `RATE_LIMIT_BURST=10`). Tune via env vars if needed.

### Certificate Safety

- Maximum validity is capped at **24 hours** (hardcoded).
- Certificates include a **5-minute clock skew** tolerance (valid 5 minutes before issuance).
- Each certificate gets a **cryptographically random** serial and nonce.
- `critical_options` like `source-address` can restrict certificate use to specific networks.

> **Enclave trust model:** the enclave validates structural properties of every signing request it receives over VSOCK (key algorithm and minimum strength, validity bound, principal count, empty/`"*"` principals, extension/critical-option key collisions) as defense-in-depth, but it does **not** re-run the host's authorization policy. The host API (`ssh-cert-api`) remains the authority for *which* principals, permissions, and critical options a given user may obtain. A compromise of the host process is therefore in scope for cert misuse (the CA key itself stays protected by the enclave + KMS PCR policy); protect the host accordingly.

**Detecting a bypass of the above.** Since the enclave can't tell `ssh-cert-api` apart from any other process on
the host, anything with root on the EC2 host can dial the enclave's VSOCK listener directly and mint a cert for
arbitrary principals — entirely bypassing the Casbin authorization described in this section. This is documented
as `SIGN-1` in `docs/THREAT-MODEL.md` and is an accepted architectural residual of the host-mediated design, not
fixable from the host side alone. The optional **`cerberus-vsock-watch`** package (`docs/vsock-connect-detection.md`)
is primarily a detective control for exactly this: it runs two independent detectors (an `auditd` rule and an
eBPF probe) that alert whenever a process other than the legitimate `ssh-cert-api` connects to the enclave, plus
an opt-in reactive-kill (`--block`) that reacts after the fact. It also ships an opt-in **preventive** LSM gate
(`--lsm-monitor`/`--lsm-enforce`, §4.6 — see [Preventive LSM gate prerequisites](#preventive-lsm-gate-prerequisites)
above) that CAN deny a connect() before it succeeds — but only from a process outside the dedicated
`cerberus-api.slice` cgroup (`--api-slice`), which `ssh-cert-api` runs under exclusively via the packaged
`Slice=cerberus-api.slice`. `--lsm-enforce` requires `--lsm-monitor` to have been set first
(`validateLSMFlags`), restoring the original monitor-first rollout practice. **This only narrows, not closes,
`SIGN-1`**: a compromised `ssh-cert-api` itself (or anything else sharing its slice) still passes the gate
untouched and can send an arbitrary signing request. Nothing running on the host can fully close this gap — but
between the detective paths and the LSM gate, exploitation by anything *other than* ssh-cert-api itself is both
observable and, opt-in, preventable. Install and enable it alongside `cerberus-api`:
```sh
sudo systemctl enable --now cerberus-vsock-watch
```

### Credential Handling

- AWS credentials are **not sent to the enclave**. The host uses its EC2 instance role directly for the `kms:Decrypt` call; only the resulting `CiphertextForRecipient` CMS envelope (which is already encrypted to the enclave's ephemeral attestation public key) crosses VSOCK.
- Debug mode provides more verbose output about VSOCK message flow. There is no AWS secret material on the wire to redact.

### Audit Trail

- Every signing request is logged with the authenticated principal and key ID.
- Static attributes embedded in certificates (e.g., `team@example.com`, `access-level@example.com`) provide audit context. Namespace custom names per [SSH cert spec §4](#ssh-certificate-extensions-and-critical-options).

---

## Testing

### Running Tests

```bash
# All tests
make test

# Individual components
./test_runner.sh api          # API service unit tests
./test_runner.sh signer       # Signer service unit tests
./test_runner.sh integration  # Integration tests (mock VSOCK)
./test_runner.sh security     # gosec + govulncheck
./test_runner.sh lint         # golangci-lint
./test_runner.sh coverage     # Coverage reports (HTML)
./test_runner.sh all          # Everything
```

### Running Specific Tests

```bash
cd ssh-cert-api && go test -v -run TestSpecificName ./internal/config
cd ssh-cert-signer && go test -v ./...
```

### Test Coverage

```bash
make test-coverage
# Reports generated at:
#   ssh-cert-api/coverage.html
#   ssh-cert-signer/coverage.html
#   integration-coverage.html
```

### Integration Tests

Integration tests (in the root module) use a mock TCP server to simulate VSOCK since VSOCK requires Nitro hardware. They create real RSA keys and validate full certificate signing flows.

```bash
# Run integration tests
go test -v ./...

# Skip integration tests (they're also skipped with -short)
go test -short -v ./...
```

### Multi-Module Note

This is **not** a Go workspace. There are three separate `go.mod` files:
- `/go.mod` — root (shared packages + integration tests)
- `/ssh-cert-api/go.mod` — API service
- `/ssh-cert-signer/go.mod` — Signer service

You must `cd` into the correct directory before running `go test`, `go build`, or `go mod tidy`.

---

## CI/CD

### GitHub Actions

The workflow at `.github/workflows/go.yml` runs four jobs on every push and pull request to `main`. The first three use a per-module matrix (root, `ssh-cert-api`, `ssh-cert-signer`); the fourth iterates internally. Each job picks the toolchain from the target module's `go.mod` (currently 1.26):

1. **Build & test** (matrix per module)
   - `go build -v ./...`
   - `go mod tidy` drift check (fails if running `go mod tidy` would change `go.mod`/`go.sum`)
   - `go test -race -shuffle=on -count=1 ./...`
2. **golangci-lint** (matrix per module) — pinned `v2.12.2` with `.golangci.yml` (bodyclose, contextcheck, errorlint, misspell, nilerr, unconvert, plus `gofmt`/`goimports`)
3. **govulncheck** (matrix per module) — `golang.org/x/vuln/cmd/govulncheck@latest`
4. **gosec** (single job, iterates) — `github.com/securego/gosec/v2@latest` at `-severity=medium`, run sequentially on root, `ssh-cert-api`, and `ssh-cert-signer`

`gosec`, `golangci-lint`, and `govulncheck` are installed by the workflow (`go install`) rather than tracked as Go 1.24+ tool dependencies; this keeps them out of `go.sum` and shrinks the supply-chain surface of a signing service.

The workflow at `.github/workflows/packages.yml` builds and lints the distribution packages on the same triggers. It reads `packaging/targets.tsv` through `packaging/targets.sh json` and runs one leg per target and architecture, each on a runner of that architecture (`ubuntu-latest` for amd64, `ubuntu-24.04-arm` for arm64) and each running `packaging/build-in-container.sh <target> --lint` exactly as `make lint-package-<target>` does locally. A new row in `targets.tsv` is a new CI leg with no workflow edit. Each leg uploads its packages as the artifact `packages-<target>-<arch>`, kept for 14 days. A target whose distribution ships no linter (UBI 10 has no `rpmlint`) still builds, and its log says `LINT UNAVAILABLE` rather than reporting a clean lint.

### Deployment Pipeline (Manual)

1. Merge to `main`
2. Build binaries and EIF: `make build && make eif-amd64`
3. Record PCR values from manifest
4. Update KMS key policy if PCR values changed
5. Deploy EIF and binary to the EC2 instance
6. Terminate old enclave, launch new one
7. Restart the API service
8. Verify with health check and test signing request

---

## Appendix

### API Request/Response Format

**POST /sign** — Sign an SSH public key

Request:
```json
{
  "ssh_key": "ssh-rsa AAAA...",
  "principals": ["ec2-user", "root"]
}
```

Response (success):
```json
{
  "signed_key": "ssh-rsa-cert-v01@openssh.com AAAA...",
  "policy_fingerprint": "3b7c9e0f…"
}
```

`ssh_key` must be a bare ECDSA P-384, ECDSA P-521 or RSA (>= 3072 bits) public key; anything else is answered 400 (see [Signing Failures](#signing-failures)).

The field name is `signed_key` — defined by `messages.SigningResponse` (`messages/messages.go`) and validated by `messages/messages_test.go`. Don't rename in docs; this is the wire contract shared with stress clients and any future SDK. `policy_fingerprint` is the value served by the [Policy Endpoint](#policy-endpoint); clients that do not cache certificates may ignore it.

### SSH Certificate Fields

Certificates generated by Cerberus include:

| Field             | Value                                         |
| ----------------- | --------------------------------------------- |
| `CertType`        | `ssh.UserCert` (user certificate)             |
| `Serial`          | Cryptographically random 64-bit number        |
| `Nonce`           | 32-byte cryptographically random value        |
| `KeyId`           | Kerberos principal (e.g., `user@REALM.COM`)   |
| `ValidPrincipals` | Authorized login usernames                    |
| `ValidAfter`      | Current time − 300 seconds                    |
| `ValidBefore`     | Current time + validity duration              |
| `Extensions`      | Permissions + custom static attributes        |
| `CriticalOptions` | SSH critical options (e.g., `source-address`) |

### SSH Server Configuration

To trust certificates signed by Cerberus, add to `/etc/ssh/sshd_config`:

```
TrustedUserCAKeys /etc/ssh/cerberus-ca.pub
```

Then place the CA public key at `/etc/ssh/cerberus-ca.pub` and reload sshd:

```bash
sudo systemctl reload sshd
```

#### AuthorizedPrincipalsFile (advanced 1-to-1 mapping)

By default, a Cerberus cert authenticates when the **local login name** you SSH to appears in the certificate's principals list — `ssh ec2-user@host` succeeds when the cert carries `ec2-user`. That keeps identity and account names in lock-step.

`AuthorizedPrincipalsFile` decouples them: for each local account (`%u`), sshd reads a file listing which **certificate principals** may assume that account. This lets you map a human identity principal (e.g. `alice`, or the realm-qualified `alice@EXAMPLE.COM` Cerberus signs) onto one or more local/role accounts (`deploy`, `ec2-user`) with an auditable, server-side allowlist — without the certificate having to carry the account name.

> When `AuthorizedPrincipalsFile` is set for an account, the implicit "login name must be a cert principal" rule **no longer applies** to that account: sshd accepts the login only if one of the cert's principals is listed in the file. List every allowed principal explicitly — including the account's own name, if you still want the default behavior for it.

**1. Point sshd at a per-account file** (`%u` expands to the target account name):

```
# /etc/ssh/sshd_config
TrustedUserCAKeys        /etc/ssh/cerberus-ca.pub
AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u
```

**2. Create the mapping files.** The directory and files must be owned by root and not group/world-writable, or sshd's `StrictModes` ignores them:

```bash
sudo mkdir -p /etc/ssh/auth_principals
# Cert principals allowed to log in AS the local 'deploy' account:
printf '%s\n' alice bob carol@EXAMPLE.COM | sudo tee /etc/ssh/auth_principals/deploy
# ...and AS 'ec2-user':
printf '%s\n' alice | sudo tee /etc/ssh/auth_principals/ec2-user
sudo chmod 0755 /etc/ssh/auth_principals
sudo chmod 0644 /etc/ssh/auth_principals/*
sudo systemctl reload sshd
```

**3. Issue an identity-scoped cert and connect.** The cert carries the *human's* principal; the server decides which accounts it maps to:

```bash
cssh --principals alice --sign-only   # cert with principal "alice"
ssh deploy@server.example.com         # allowed: "alice" is listed in .../deploy
ssh ec2-user@server.example.com       # allowed: "alice" is listed in .../ec2-user
ssh root@server.example.com           # denied: no /etc/ssh/auth_principals/root
```

**Scope it to specific accounts.** Setting `AuthorizedPrincipalsFile` globally changes the rule for *every* account. To remap only some accounts and keep the default (principal == login name) everywhere else, put it in a `Match` block:

```
Match User deploy,ec2-user
    AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u
```

**Static file vs. dynamic command.** `AuthorizedPrincipalsFile` is the static form. For decisions that depend on certificate *contents* — a custom `team` / `access-level` extension, time of day, an external lookup — use `AuthorizedPrincipalsCommand` instead (see [Acting on custom extensions server-side](#acting-on-custom-extensions-server-side)). Either way the mapping is an **additional** gate: the certificate must still be signed by the trusted CA, unexpired, and satisfy any `source-address` / critical options.

#### Role principals with Cerberus principal mapping

`AuthorizedPrincipalsFile` gives every host a per-account allowlist, but with plain `allowed_principals` entries the
certificate still carries whatever name the user requested. **Principal mapping** lets a group turn a requested name
into a role principal, so the same `cssh root@host` yields a different certificate depending on the caller's group,
and each host decides which roles may become `root`:

```yaml
groups:
  sysadmins:
    members: ["dave@REALM.COM"]
    certificate_rules:
      validity: "8h"
      allowed_principals:
        - root: global-root       # request "root", cert principal "global-root"
  webmasters:
    members: ["erin@REALM.COM"]
    certificate_rules:
      validity: "4h"
      allowed_principals:
        - root: webserver-root    # same request, a different role principal
```

On **every** host, `/etc/ssh/auth_principals/root` lists the fleet-wide role; Apache hosts add the web role:

```bash
# every host
printf '%s\n' global-root | sudo tee /etc/ssh/auth_principals/root
# Apache hosts only
printf '%s\n' global-root webserver-root | sudo tee /etc/ssh/auth_principals/root
```

Now `cssh root@db01` works for Dave (cert principal `global-root`) and fails for Erin (her cert says
`webserver-root`, which `db01` does not list), while `cssh root@web01` works for both. Neither certificate carries
the literal `root`, so a host that has **not** been given an `AuthorizedPrincipalsFile` for `root` rejects both —
the mapping fails closed.

Rules of the road:

- Only the **left-hand** name is requestable. `cssh --principals global-root` is refused with `403` unless a plain
  `global-root` entry (or `*`) also exists in the group.
- The mapped certificate carries **only** the target, never the requested name as well.
- A target may be the reserved `$self`, which issues the **caller's own uid** rather than a fixed name — see
  [Identity-scoped principals with `$self`](#identity-scoped-principals-with-self).
- A user in several groups gets the **first group alphabetically** that covers the request — and that group's
  mapping. Dave in both `sysadmins` and `webmasters` gets `global-root` (`s` sorts before `w`); name groups so the
  broader role sorts first, or keep memberships disjoint.
- `*` may appear as a plain entry alongside mappings (the mapping wins for its own name; everything else is issued
  as requested) but may be neither side of a mapping. The same requested name may not map to two different targets.
- `--all-principals` expands to the group's **issued** names (`global-root`, not `root`).
- Both names are logged: `sign.success` carries `requested_principals` and `granted_principals`.
- `cssh` records the requested set next to the cert (`<key>-cert.requested`) so its cache keeps working even
  though the cert's principals differ from the request (see `docs/cssh.md`).
- **Policy changes invalidate client caches — but never issued certificates.** Enabling or changing a mapping is a
  config change plus restart, which changes the server's policy fingerprint (`GET /policy`, also returned on every
  `/sign`). A current `cssh` records that fingerprint beside each cached cert and re-signs on its next invocation when it
  differs, so honest users pick up the new principal immediately. Certificates already issued — including any a user
  copied elsewhere — remain valid until they expire: the boundary for a hostile holder is the validity window, so
  **shorten `validity` before a restrictive change** if that window matters.
- **Still upgrade `cerberus-client` first.** The `cssh` wrapper is a separate package (architecture-specific since 0.14.0, when it gained the `cerberus-session` renewal bridge). An older `cssh` neither
  checks the fingerprint nor records the request: once the server maps the requested name it re-signs on **every**
  invocation, hammering the per-principal rate limit (`RATE_LIMIT_RPS=5`, burst 10) with a full Kerberos + HTTPS +
  enclave round trip each time. Upgrading the client against an old server is harmless (`/policy` returns 404 and the
  client keeps its previous behaviour); once the server is upgraded, each cached cert re-signs exactly once to record
  its fingerprint.
- **The caller's own uid is never remapped.** With `self_principal` enabled, an entry `dave: dave-role` applies to
  other members who request `dave`, but Dave requesting his own uid gets `dave` — the self-service path is independent
  of group membership by design.

#### Identity-scoped principals with `$self`

A static target gives every member of a group the same certificate principal, so the certificate itself cannot say
which human used it. The reserved target `$self` issues the **caller's own short uid** instead:

```yaml
groups:
  humans:
    members: ["jsmith@REALM.COM", "alice@REALM.COM"]
    certificate_rules:
      validity: "8h"
      allowed_principals:
        - root: $self
self_principal:
  enabled: true
  realms: [REALM.COM]
```

`jsmith` runs the usual `cssh root@host` and receives a certificate whose principal is `jsmith`. Each host lists the
humans allowed to become root:

```bash
printf '%s\n' jsmith alice | sudo tee /etc/ssh/auth_principals/root
```

Every login is now attributable in sshd's own logs, and removing one person is a line in that file or a
group-membership change — no shared-principal rotation.

- `$self` is valid **only as a mapping target**. `- $self` as a plain entry is refused at config load, so is any other
  `$`-prefixed target (a typo such as `$selff` fails loudly instead of being issued literally), and `/sign` refuses a
  *requested* principal beginning with `$` with a `400`.
- It **requires the `self_principal` block**: `enabled: true`, the caller's realm in `realms`, and the uid absent from
  `deny`. Those gates are what stop `jsmith@FOO.COM` and `jsmith@BAR.COM` collapsing onto local account `jsmith`. A
  group using `$self` while the block is disabled refuses to start.
- A caller the gate refuses does **not** get a 403 outright: that group simply does not cover the request, and the
  first alphabetical group that does still wins. Run with `DEBUG=true` to see `authz.self_target.ineligible`.
- `--all-principals` expands `$self` to the caller's uid alongside the static entries, and omits it for a caller the
  gate refuses.
- The caller's own uid is never remapped, so a group containing both `jsmith: some-role` and `root: $self` still issues
  plain `jsmith` when `jsmith` requests their own uid.

##### Making the requested name a mode rather than an account

`cssh root-ro@host` asks ssh to log in to an account called `root-ro`, which need not exist. Set `login_as_issued: true`
on the group and the certificate carries `login-as-principal@cerberus`, a flag extension sshd ignores and `cssh` reads:
the client logs in as the certificate's single principal instead of the name you typed, and says so on stderr when the
name changes. The requested name becomes a mode selector, and the session lands on the account the mapping issued.

Paired with a forced command this gives a read-only troubleshooting session that is attributable per human, with no
shared account and no `AuthorizedPrincipalsFile` anywhere:

```yaml
groups:
  roam-users:
    members: ["jsmith@REALM.COM", "alice@REALM.COM"]
    certificate_rules:
      validity: "1h"
      login_as_issued: true
      allowed_principals:
        - root-ro: $self
      permissions:
        permit-pty: ""                    # required, or the session gets no tty
      critical_options:
        force-command: "/usr/bin/sudo -n /usr/local/bin/roam"
```

`jsmith` runs `cssh root-ro@host`, the certificate is issued for `jsmith` with the forced command, the client connects
as `jsmith`, and the session is the read-only shell. Set `ExposeAuthInfo yes` in `sshd_config` and the tool can read the
certificate named by `$SSH_USER_AUTH` to confirm the forced command is its own and to log the KeyId and serial, which
tie the session back to the `sign.success` entry on the API.

Two properties are worth stating plainly. The extension is applied only to a single-principal certificate, so a group
combining it with `--all-principals` leaves the login name alone and warns. And a forced command restricts the session,
not the human: anyone who can obtain an ordinary certificate for their own account can still open an unrestricted
session, so this is a mode users choose, not a boundary that contains them.

### Client Usage

```bash
# Get a Kerberos ticket
kinit user@REALM.COM

# Request a signed certificate
curl -k --negotiate -u : \
  -X POST https://cerberus.example.com:8443/sign \
  -H "Content-Type: application/json" \
  -d "{\"ssh_key\": \"$(cat ~/.ssh/id_ecdsa.pub)\", \"principals\": [\"ec2-user\"]}" \
  -o ~/.ssh/id_ecdsa-cert.pub

# Verify the certificate
ssh-keygen -L -f ~/.ssh/id_ecdsa-cert.pub

# SSH using the certificate (automatic if cert matches key)
ssh ec2-user@server.example.com
```

### File Locations Summary

**RPM install** (recommended):

| File             | Location                                  | Notes                                                                                                                              |
| ---------------- | ----------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| API binary       | `/usr/bin/ssh-cert-api`                   | —                                                                                                                                  |
| Signer binary    | `/usr/bin/ssh-cert-signer`                | —                                                                                                                                  |
| API config       | `/etc/cerberus/config.yaml`               | Copy from `.example`                                                                                                               |
| API sysconfig    | `/etc/sysconfig/cerberus-api`             | Env vars                                                                                                                           |
| Signer sysconfig | `/etc/sysconfig/cerberus-signer`          | Enclave params                                                                                                                     |
| Kerberos keytab  | `/etc/cerberus/krb5.keytab`               | —                                                                                                                                  |
| Enclave wrapper  | `/usr/libexec/cerberus/run-enclave.sh`    | Used by systemd                                                                                                                    |
| EIF image        | `/usr/share/cerberus/ssh-cert-signer.eif` | Place after build; **rename on copy** — `EIF_PATH` is arch-less. The host RPM is per-arch, so only one EIF arch is valid per host. |
| Log directory    | `/var/log/cerberus/`                      | Owned by `cerberus`                                                                                                                |

**Manual install**:

| File             | Location                                  | Notes          |
| ---------------- | ----------------------------------------- | -------------- |
| API binary       | `/opt/cerberus/ssh-cert-api`              | —              |
| API config       | `/opt/cerberus/config.yaml`               | —              |
| TLS cert         | `/opt/cerberus/cert.pem`                  | —              |
| TLS key          | `/opt/cerberus/key.pem`                   | —              |
| Kerberos keytab  | `/etc/cerberus/krb5.keytab`               | —              |
| EIF image        | `/opt/cerberus/ssh-cert-signer-amd64.eif` | —              |
| Encrypted CA key | `/app/ca_key.enc` (inside enclave)        | —              |
| PCR manifest     | `ssh-cert-signer/pcr-manifest-amd64.json` | Build artifact |

### Port Reference

| Port | Protocol | Service         | Purpose                          |
| ---- | -------- | --------------- | -------------------------------- |
| 8443 | HTTPS    | ssh-cert-api    | Client-facing API                |
| 5000 | VSOCK    | ssh-cert-signer | Key-load and signing (Host → Enclave) |
