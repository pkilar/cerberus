# KMS Key Policy for Nitro Enclave Attestation

## Overview

When the signer service runs inside a Nitro Enclave, the CA key is decrypted via a **host-mediated** attested KMS Decrypt: the enclave generates an NSM attestation document, and the host (`ssh-cert-api`, using its EC2 instance-role credentials) calls `kms.Decrypt` with that document as the `Recipient`. The document cryptographically proves the enclave's identity (its image hash, kernel, and application measurements) to AWS KMS, and KMS returns the plaintext encrypted to the enclave's attestation public key — so only the enclave can read it, regardless of which principal made the call. KMS can then enforce conditions on the key policy that restrict decryption to a specific enclave image.

Without a PCR condition in the key policy, KMS validates the attestation document signature (proving it came from *some* Nitro Enclave) but does not restrict *which* enclave image can decrypt. Adding PCR conditions is what completes the attestation chain.

> **Critical — deny non-attested `Decrypt`.** Because the decrypt is host-mediated, the host process holds both the KMS-encrypted CA-key ciphertext and (via the EC2 instance role) `kms:Decrypt` permission. The *only* thing preventing a compromised host from issuing a plain `Decrypt` (no `Recipient`) and reading the plaintext CA key is the key policy: grant the instance role `Decrypt` **only** under a `kms:RecipientAttestation:ImageSha384` / `PCR0` condition, with **no** other statement granting it an unconditioned `Decrypt`. A request without an attestation document then fails the condition and is denied. The calling principal is the same EC2 instance role as before this change (the host previously forwarded those same credentials into the enclave), so a correctly-scoped policy needs *verification*, not new grants.

## PCR Values

PCR (Platform Configuration Register) values are SHA-384 hashes generated during `nitro-cli build-enclave`:

| PCR  | Description                     | Changes when...                         |
| ---- | ------------------------------- | --------------------------------------- |
| PCR0 | Enclave image file hash         | Any code, binary, or dependency changes |
| PCR1 | Linux kernel and bootstrap hash | Base image or kernel changes            |
| PCR2 | Application hash                | Application binary changes              |

After building the EIF, PCR values are saved to `ssh-cert-signer/pcr-manifest-{arch}.json`:

```bash
make eif-amd64   # produces pcr-manifest-amd64.json
make eif-arm64   # produces pcr-manifest-arm64.json
```

Example manifest:

```json
{
  "Architecture": "amd64",
  "EIF": "ssh-cert-signer-amd64.eif",
  "PCR0": "abc123...",
  "PCR1": "def456...",
  "PCR2": "ghi789..."
}
```

## Production Key Policy

For production, add a `Condition` block to the KMS key policy that restricts `kms:Decrypt` to the specific enclave image:

```json
{
  "Sid": "AllowEnclaveDecrypt",
  "Effect": "Allow",
  "Principal": {
    "AWS": "arn:aws:iam::ACCOUNT_ID:role/ENCLAVE_INSTANCE_ROLE"
  },
  "Action": "kms:Decrypt",
  "Resource": "*",
  "Condition": {
    "StringEqualsIgnoreCase": {
      "kms:RecipientAttestation:PCR0": "PCR0_VALUE_FROM_MANIFEST"
    }
  }
}
```

Replace `ACCOUNT_ID`, `ENCLAVE_INSTANCE_ROLE`, and `PCR0_VALUE_FROM_MANIFEST` with actual values. The PCR0 value comes from `pcr-manifest-{arch}.json` after building the EIF.

> **PCR0 changes whenever an input to the enclave image changes, and releases after 0.18.1 changed two.** The `Dockerfile` builds from `amazonlinux:2023@sha256:<index digest>` (0.18.1 and earlier used the floating `amazonlinux:latest`), and the signer binary is built with `CGO_ENABLED=0 -trimpath -buildvcs=false`. The first EIF built from such a release therefore has a different PCR0 from any EIF built before: update the `kms:RecipientAttestation:PCR0` value from the new manifest **before** deploying it, or the attested `Decrypt` fails. Bumping the pinned base digest changes PCR0 again.

You can also enforce multiple PCR values for stricter validation:

```json
"Condition": {
  "StringEqualsIgnoreCase": {
    "kms:RecipientAttestation:PCR0": "...",
    "kms:RecipientAttestation:PCR1": "...",
    "kms:RecipientAttestation:PCR2": "..."
  }
}
```

## Defense in depth: pin the CA public key

The packaged signer pins the CA public key **by default**: the `Dockerfile` COPYs `ca_key.pub` into the enclave image (so it is covered by PCR0) and sets `CA_PUBLIC_KEY_PATH=/app/ca_key.pub`. On startup the enclave compares the decrypted key's public half to this pin and **refuses to load on mismatch**. The enclave *code* still treats the pin as opt-in — an EIF built without `ca_key.pub` and without the variable logs `loadkey.ca_pubkey.unpinned` and proceeds — so the default is "pinned" without making a missing pin a hard startup failure (which would break already-deployed EIFs on upgrade). To opt out, remove the `ca_key.pub` COPY/ENV from the `Dockerfile`.

The pin defends against a compromised host substituting a *different* ciphertext into the host-mediated **first** `Decrypt` — which is only feasible if the CMK grants `kms:Encrypt` (or via rollback to an old ciphertext that is still decryptable under the CMK). The primary substitution defense is the attestation-conditioned, **Decrypt-only** key policy above: with no `Encrypt` grant the attacker cannot craft a substitute ciphertext, so the pin is belt-and-suspenders rather than required. (Separately, a *post-load* swap — re-driving `CompleteKeyLoad` to replace an already-installed CA — is blocked unconditionally by the enclave's load gate, independent of the pin; see `ssh-cert-signer/cmd/ssh-cert-signer/main.go`.)

## Startup check: KMS policy canary

The "deny non-attested `Decrypt`" requirement above is otherwise only a log reminder (`startup.kms_policy_reminder`). Setting `KMS_POLICY_CANARY_PATH` on `ssh-cert-api` makes the host *prove it* at every startup, before the CA key is released to the enclave.

**Why a canary.** Trying a plain `Decrypt` of the CA-key ciphertext itself would decrypt the CA key in the clear if the policy were wrong. The check therefore uses a throwaway ciphertext encrypted under the **same CMK**, so it is governed by the same key policy but protects nothing.

**What happens.** After the attested `Decrypt` succeeds (which also reports the `KeyId` of the key that decrypted the CA ciphertext) and before `CompleteKeyLoad`, the API calls `kms:Decrypt` on the canary with **no** `Recipient`, passing that `KeyId` so KMS rejects a canary encrypted under a different key (`IncorrectKeyException`) rather than letting it vouch for another key's policy:

| KMS result                          | Log event (level)                        | Outcome                                                         |
| ----------------------------------- | ---------------------------------------- | --------------------------------------------------------------- |
| `AccessDeniedException`             | `keyload.canary.denied` (Info)           | Policy requires attestation; load continues                     |
| Success (plaintext returned)        | `keyload.canary.decrypted` (Error)       | Policy allows non-attested `Decrypt`; API exits, enclave gets nothing |
| Anything else (`IncorrectKeyException`, throttling, network, empty `KeyId`, ...) | `keyload.canary.inconclusive` (Error) | Fails closed; API exits, enclave gets nothing |

Missing the policy check when the operator explicitly asked for it is treated as worse than a restart loop; KMS outages already block the attested `Decrypt` anyway. The plaintext of a successful canary is zeroed immediately.

**Create a canary** (once per CMK; the content is irrelevant, only the key matters):

```bash
aws kms encrypt --key-id <CMK ARN> \
  --plaintext fileb://<(head -c 32 /dev/urandom) \
  --query CiphertextBlob --output text | base64 -d > kms-policy-canary.enc
```

Install it where the service can read it (e.g. `/etc/cerberus/kms-policy-canary.enc`) and set `KMS_POLICY_CANARY_PATH` to that path. The file must exist, be non-empty and be at most 64 KiB; a set-but-blank variable is a startup error. The canary is not a secret, but do not reuse the CA-key ciphertext for it.

**Limits of the check.**

- It proves only that a **plain** `Decrypt` is denied for the instance role. It does **not** prove the PCR0 (or other attestation) value in the policy is correct; a wrong PCR0 still passes here and instead surfaces as the attested `Decrypt` failing.
- `AccessDeniedException` for some *other* reason (for example an encryption-context condition the canary does not satisfy, or an explicit deny unrelated to attestation) also passes the check, because the canary cannot tell the reasons apart.
- A development enclave (no `/dev/nsm`) decrypts the CA key itself with a plain `Decrypt`, which is exactly what the canary exists to rule out, so with `KMS_POLICY_CANARY_PATH` set that load is refused (`keyload.canary.unattested_load`). Leave the variable unset on development enclaves.
- It cannot tell which key a mis-made canary was encrypted under if KMS authorizes against the blob's key rather than the requested `KeyId`; make the canary with the CA key's ARN (the command above) so the question never arises. The evaluation order has not been verified against live KMS.
- A development policy with no `Condition` (see below) makes the canary fail by design.

## Residual risk: the attestation key is RSA-2048

The envelope KMS returns (`CiphertextForRecipient`) is AES-256-CBC content under a key wrapped to the enclave's ephemeral RSA-2048 attestation key (`RSAES_OAEP_SHA_256`, the only algorithm KMS `RecipientInfo` allows). AWS does not document which RSA sizes KMS accepts for that key, and there is no ML-KEM recipient option, so the size is unchanged. Anyone who records the envelope and later breaks RSA-2048 recovers the CA private key (harvest-now-decrypt-later; `KMS-8` in `THREAT-MODEL.md`). Rotate the CA key periodically, limit who can capture the host's memory or its KMS responses, and revisit when KMS offers a post-quantum recipient. Raising the key to 3072 or 4096 bits needs a test against live KMS first.

## Development Mode

During development, omit the `Condition` block entirely:

```json
{
  "Sid": "AllowEnclaveDecrypt",
  "Effect": "Allow",
  "Principal": {
    "AWS": "arn:aws:iam::ACCOUNT_ID:role/ENCLAVE_INSTANCE_ROLE"
  },
  "Action": "kms:Decrypt",
  "Resource": "*"
}
```

KMS will still validate that the attestation document is properly signed by AWS (proving it came from a real Nitro Enclave), but it will not enforce specific PCR values. This avoids friction when rebuilding the enclave frequently during development, since PCR values change with every build.

**This is NOT suitable for production.** Without PCR conditions, any Nitro Enclave running under the same IAM role can obtain the CA key — and because the decrypt is host-mediated, a compromised host could also issue a plain (non-attested) `Decrypt` and read the plaintext directly. Production policies MUST be attestation-conditioned (see the Critical note above).

## Updating the Policy After a Build

PCR values change with every build. After deploying a new enclave image to production:

1. Build the EIF: `make eif-amd64`
2. Read the new PCR values from `ssh-cert-signer/pcr-manifest-amd64.json`
3. Update the KMS key policy with the new PCR0 value
4. Deploy the new EIF and restart the enclave

## Fallback Behavior

If the signer runs outside an enclave (e.g., during local development or integration testing), the NSM device (`/dev/nsm`) is not available. The signer has ordinary network access in this case and performs a direct non-attested `kms.Decrypt` itself (no host mediation, no proxy). This logs a warning:

```
NSM device not found — running without attestation (development mode)
```

In this mode, the KMS key policy must NOT have PCR conditions, or decryption will fail.
