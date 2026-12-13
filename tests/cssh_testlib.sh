# shellcheck shell=bash
# Shared sandbox for the cssh_*_test.sh suites that exercise credential handling,
# argument parsing and output hygiene. Sourced, never run: the caller sets
# SUITE (a short name used in messages and temp dirs) before sourcing, and then
# defines test_* functions and calls run_tests.
#
# The tests drive the real cssh function from packaging/profile.d/cssh.sh with
# curl, klist and ssh replaced by stubs on PATH, and jq wrapped so its argv is
# recorded too. No network, no Kerberos, no Cerberus server, and no writes
# outside a temp sandbox (HOME is redirected into it). The suites are portable
# shell and run under both shells cssh supports:
#     bash tests/<suite>.sh
#     zsh tests/<suite>.sh
#
# Set CSSH_TEST_KEEP=1 to leave each sandbox behind for inspection.

# shellcheck disable=SC2329  # test bodies are dispatched indirectly via "$_t".

unset CDPATH  # keep `cd` from resolving the script path somewhere else
REPO_ROOT=$(cd -- "$(dirname -- "$0")/.." && pwd) || exit 1
CSSH_SH="$REPO_ROOT/packaging/profile.d/cssh.sh"

if [ ! -r "$CSSH_SH" ]; then
    printf '%s: cannot read %s\n' "$SUITE" "$CSSH_SH" >&2
    exit 1
fi

for _dep in ssh-keygen jq awk grep mktemp sed timeout; do
    if ! command -v "$_dep" >/dev/null 2>&1; then
        printf '%s: missing required tool: %s\n' "$SUITE" "$_dep" >&2
        exit 1
    fi
done

# Resolve the real binaries before any stub shadows them on PATH.
REAL_SSH_KEYGEN=$(command -v ssh-keygen)
REAL_JQ=$(command -v jq)
REAL_DATE=$(command -v date)
# shellcheck disable=SC2034  # read by the suites that source this file
REAL_CURL=$(command -v curl 2>/dev/null || true)

# shellcheck source-path=SCRIPTDIR
# shellcheck source=../packaging/profile.d/cssh.sh
. "$CSSH_SH"

if ! command -v cssh >/dev/null 2>&1; then
    printf '%s: sourcing %s did not define cssh\n' "$SUITE" "$CSSH_SH" >&2
    exit 1
fi

TESTS_RUN=0
TESTS_FAILED=0

# fail aborts the current test. Each test body runs in its own subshell, so
# exiting here fails exactly one test rather than the whole suite.
fail() {
    printf '      %s\n' "$1" >&2
    exit 1
}

# write_stubs installs the fake tools.
#
# curl records every call. Its argv goes to $STUB_CURL_ARGV (one argument per
# line, calls separated by "=== call"), and, when it was told `-K -`, the config
# it read from stdin goes to $STUB_CURL_CFG. Keeping the two apart is the whole
# point: a secret that shows up in the first is visible in /proc/<pid>/cmdline,
# one that shows up only in the second is not. The URL of each call is appended
# to $STUB_CURL_URLS. It answers by URL, looking for request parameters in argv
# and config alike so the same stub serves a client that passes them either way.
#
# jq is the real one behind a wrapper that appends its argv to the same argv log.
#
# sleep does not sleep: it appends its argument to $STUB_SLEEP_LOG and moves a
# fake clock forward by that many seconds ($STUB_CLOCK_OFFSET), which the date
# stub adds to `date +%s`. A device-flow login therefore takes no wall time, yet
# its poll interval and its deadline can both be observed.
write_stubs() {
    cat >"$SANDBOX/bin/curl" <<'STUB'
#!/bin/sh
outfile=""
url=""
prev=""
cfg=""
printf '=== call\n' >>"$STUB_CURL_ARGV"
for a in "$@"; do
    printf '%s\n' "$a" >>"$STUB_CURL_ARGV"
    if [ "$prev" = "-o" ]; then outfile=$a; fi
    if [ "$prev" = "-K" ] && [ "$a" = "-" ]; then
        cfg=$(cat)
        printf '=== call\n%s\n' "$cfg" >>"$STUB_CURL_CFG"
    fi
    prev=$a
    url=$a
done
printf '%s\n' "$url" >>"$STUB_CURL_URLS"
all="$* $cfg"
case "$url" in
    */.well-known/openid-configuration)
        if [ -n "${STUB_DISCOVERY_FILE:-}" ]; then
            cp "$STUB_DISCOVERY_FILE" "$outfile"
            printf '200'
            exit 0
        fi
        printf '{"device_authorization_endpoint":"https://idp.test/device","token_endpoint":"https://idp.test/token"}\n' >"$outfile"
        printf '200'
        ;;
    https://idp.test/device)
        if [ -n "${STUB_DEVICE_FILE:-}" ]; then
            cp "$STUB_DEVICE_FILE" "$outfile"
        else
            printf '{"device_code":"DC-SECRET-321","user_code":"ABCD-EFGH","verification_uri":"https://idp.test/activate","interval":0,"expires_in":60}\n' >"$outfile"
        fi
        printf '%s' "${STUB_DEVICE_CODE:-200}"
        ;;
    https://idp.test/token)
        case "$all" in
            *grant_type=refresh_token*)
                if [ -n "${STUB_REFRESH_CODE:-}" ]; then
                    printf '{"error":"invalid_grant"}\n' >"$outfile"
                    printf '%s' "$STUB_REFRESH_CODE"
                    exit 0
                fi
                ;;
        esac
        # STUB_TOKEN_ERROR=<error>: answer every device-code poll with that OAuth error.
        # STUB_PENDING_N=<n>: answer the first n device-code polls "authorization_pending".
        case "$all" in
            *device_code=*)
                if [ -n "${STUB_TOKEN_ERROR:-}" ]; then
                    printf '{"error":"%s"}\n' "$STUB_TOKEN_ERROR" >"$outfile"
                    printf '400'
                    exit 0
                fi
                if [ -n "${STUB_PENDING_N:-}" ]; then
                    polls=$(cat "$STUB_PENDING_FILE" 2>/dev/null || echo 0)
                    if [ "$polls" -lt "$STUB_PENDING_N" ]; then
                        echo $((polls + 1)) >"$STUB_PENDING_FILE"
                        printf '{"error":"authorization_pending"}\n' >"$outfile"
                        printf '400'
                        exit 0
                    fi
                fi
                ;;
        esac
        printf '{"access_token":"AT-NEW-789","id_token":"ID-NEW-000","refresh_token":"RT-NEW-555","expires_in":3600}\n' >"$outfile"
        printf '200'
        ;;
    */policy)
        printf '{"policy_fingerprint":"%s"}\n' "${STUB_POLICY_FP:-fp}" >"$outfile"
        printf '200'
        ;;
    */sign)
        if [ -n "${STUB_SIGN_BODY_FILE:-}" ]; then
            cp "$STUB_SIGN_BODY_FILE" "$outfile"
        else
            jq -n --arg k "$(cat "$STUB_SIGNED_CERT")" --arg f "${STUB_POLICY_FP:-fp}" \
                '{signed_key: $k, policy_fingerprint: $f}' >"$outfile"
        fi
        printf '%s' "${STUB_SIGN_CODE:-200}"
        ;;
    *)
        : >"$outfile"
        printf '404'
        ;;
esac
exit 0
STUB

    cat >"$SANDBOX/bin/jq" <<STUB
#!/bin/sh
printf '=== jq\n' >>"\$STUB_CURL_ARGV"
for a in "\$@"; do printf '%s\n' "\$a" >>"\$STUB_CURL_ARGV"; done
exec "$REAL_JQ" "\$@"
STUB

    cat >"$SANDBOX/bin/sleep" <<'STUB'
#!/bin/sh
printf '%s\n' "$1" >>"$STUB_SLEEP_LOG"
off=$(cat "$STUB_CLOCK_OFFSET" 2>/dev/null || echo 0)
echo $((off + $1)) >"$STUB_CLOCK_OFFSET"
exit 0
STUB

    cat >"$SANDBOX/bin/date" <<STUB
#!/bin/sh
if [ "\$#" -eq 1 ] && [ "\$1" = '+%s' ]; then
    off=\$(cat "\$STUB_CLOCK_OFFSET" 2>/dev/null || echo 0)
    echo \$(( \$("$REAL_DATE" +%s) + off ))
    exit 0
fi
exec "$REAL_DATE" "\$@"
STUB

    cat >"$SANDBOX/bin/klist" <<'STUB'
#!/bin/sh
exit 0
STUB

    # Records every call and answers `ssh -G` so cssh can resolve the login name.
    cat >"$SANDBOX/bin/ssh" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >>"$STUB_SSH_LOG"
if [ "${1:-}" = "-G" ]; then
    printf 'user %s\n' "${STUB_SSH_G_USER:-nobody}"
fi
exit 0
STUB

    cat >"$SANDBOX/bin/ssh-keygen" <<STUB
#!/bin/sh
exec "$REAL_SSH_KEYGEN" "\$@"
STUB

    chmod +x "$SANDBOX/bin/curl" "$SANDBOX/bin/jq" "$SANDBOX/bin/klist" \
        "$SANDBOX/bin/sleep" "$SANDBOX/bin/date" \
        "$SANDBOX/bin/ssh" "$SANDBOX/bin/ssh-keygen" \
        || fail "could not make the stubs executable"
}

cssh_test_cleanup() {
    if [ -n "${SANDBOX:-}" ] && [ -z "${CSSH_TEST_KEEP:-}" ]; then
        rm -rf "$SANDBOX"
    fi
    return 0
}

# setup builds a fresh sandbox: stubs on PATH, HOME redirected, a user key, a
# throwaway CA, and the logs. Exports the environment cssh reads.
setup() {
    SANDBOX=$(mktemp -d "${TMPDIR:-/tmp}/${SUITE}.XXXXXX") || exit 1
    [ -z "${CSSH_TEST_KEEP:-}" ] || printf '      sandbox: %s\n' "$SANDBOX" >&2

    mkdir -p "$SANDBOX/bin" "$SANDBOX/.ssh"
    write_stubs
    PATH="$SANDBOX/bin:$PATH"
    export PATH

    # Redirect HOME so nothing can touch the real ~/.ssh or the OIDC cache.
    HOME="$SANDBOX"
    export HOME
    XDG_CACHE_HOME="$SANDBOX/cache"
    export XDG_CACHE_HOME

    "$REAL_SSH_KEYGEN" -q -t ecdsa -b 384 -N '' -C cssh-test-ca -f "$SANDBOX/ca" \
        || fail "could not generate a test CA key"
    "$REAL_SSH_KEYGEN" -q -t ecdsa -b 384 -N '' -C cssh-test-user \
        -f "$SANDBOX/.ssh/id_ecdsa" \
        || fail "could not generate a test user key"

    PUBKEY="$SANDBOX/.ssh/id_ecdsa.pub"
    SERVER_CERT="$SANDBOX/server-cert.pub"
    SSH_LOG="$SANDBOX/ssh-invocations"
    : >"$SSH_LOG"

    STUB_CURL_ARGV="$SANDBOX/curl-argv"
    STUB_CURL_CFG="$SANDBOX/curl-cfg"
    STUB_CURL_URLS="$SANDBOX/curl-urls"
    : >"$STUB_CURL_ARGV"; : >"$STUB_CURL_CFG"; : >"$STUB_CURL_URLS"
    STUB_SLEEP_LOG="$SANDBOX/sleep-log"
    STUB_CLOCK_OFFSET="$SANDBOX/clock-offset"
    : >"$STUB_SLEEP_LOG"; echo 0 >"$STUB_CLOCK_OFFSET"
    export STUB_SLEEP_LOG STUB_CLOCK_OFFSET

    CSSH_PUBKEY="$PUBKEY"
    CERBERUS_URL="https://cerberus.test"
    CSSH_AUTH=kerberos
    export CSSH_PUBKEY CERBERUS_URL CSSH_AUTH
    unset CSSH_PRINCIPALS CERBERUS_CACERT CSSH_REFRESH_BEFORE CSSH_AUTOGEN \
        CSSH_CERT_OUTPUT CSSH_OIDC_ISSUER CSSH_OIDC_CLIENT_ID CSSH_OIDC_CLIENT_SECRET \
        CSSH_OIDC_CACERT CSSH_OIDC_SCOPE CSSH_OIDC_AUDIENCE CSSH_OIDC_TOKEN CSSH_OIDC_OPEN

    STUB_SIGNED_CERT="$SERVER_CERT"
    STUB_SSH_LOG="$SSH_LOG"
    STUB_SSH_G_USER=alice
    export STUB_SIGNED_CERT STUB_SSH_LOG STUB_SSH_G_USER \
        STUB_CURL_ARGV STUB_CURL_CFG STUB_CURL_URLS
    STUB_PENDING_FILE="$SANDBOX/pending-polls"
    export STUB_PENDING_FILE
    unset STUB_SIGN_CODE STUB_SIGN_BODY_FILE STUB_DEVICE_FILE STUB_REFRESH_CODE STUB_PENDING_N STUB_TOKEN_ERROR STUB_DISCOVERY_FILE STUB_DEVICE_CODE
}

# mint_cert <dest> <serial>: a certificate for the sandbox key, as the server
# would return it from /sign.
mint_cert() {
    cp "$PUBKEY" "$SANDBOX/mint.pub" || fail "could not stage a key to sign"
    "$REAL_SSH_KEYGEN" -q -s "$SANDBOX/ca" -I cssh-test -n alice \
        -z "$2" -V +1h "$SANDBOX/mint.pub" \
        || fail "ssh-keygen could not mint a certificate"
    mv "$SANDBOX/mint-cert.pub" "$1" || fail "could not place the minted cert"
    rm -f "$SANDBOX/mint.pub"
}

# oidc_env points cssh at the stub identity provider.
oidc_env() {
    CSSH_AUTH=oidc
    CSSH_OIDC_ISSUER="https://idp.test"
    CSSH_OIDC_CLIENT_ID="cssh-client"
    CSSH_OIDC_CLIENT_SECRET="CS-SECRET-456"
    export CSSH_AUTH CSSH_OIDC_ISSUER CSSH_OIDC_CLIENT_ID CSSH_OIDC_CLIENT_SECRET
}

# write_token_cache <access> <refresh> <expiry-offset-seconds>: a cached OIDC
# token matching the sandbox's issuer, client, audience and scope.
write_token_cache() {
    mkdir -p "$XDG_CACHE_HOME/cerberus" || fail "could not create the token cache dir"
    jq -n --arg at "$1" --arg rt "$2" --argjson exp "$(($(date +%s) + $3))" \
        '{issuer:"https://idp.test", client_id:"cssh-client", audience:"",
          scope:"openid profile email groups offline_access",
          access_token:$at, id_token:"", refresh_token:$rt, expiry:$exp}' \
        >"$XDG_CACHE_HOME/cerberus/oidc-token.json" || fail "could not write the token cache"
}

# clear_logs forgets everything the stubs recorded so far, including the jq
# calls that test setup itself made through the jq wrapper.
clear_logs() {
    : >"$SSH_LOG"; : >"$STUB_CURL_ARGV"; : >"$STUB_CURL_CFG"; : >"$STUB_CURL_URLS"
    : >"$STUB_SLEEP_LOG"; echo 0 >"$STUB_CLOCK_OFFSET"
}

# run_cssh clears the logs, then calls cssh with the given arguments.
run_cssh() {
    clear_logs
    cssh "$@" >"$SANDBOX/out" 2>"$SANDBOX/err"
    CSSH_RC=$?
    return 0
}

assert_ok() {
    [ "$CSSH_RC" -eq 0 ] || fail "cssh exited $CSSH_RC: $(cat "$SANDBOX/err")"
}

assert_rc() {
    [ "$CSSH_RC" -eq "$1" ] || fail "cssh exited $CSSH_RC, want $1: $(cat "$SANDBOX/err")"
}

assert_stderr_contains() {
    grep -Fq -- "$1" "$SANDBOX/err" || fail "stderr missing '$1': $(cat "$SANDBOX/err")"
}

assert_stderr_lacks() {
    if grep -Fq -- "$1" "$SANDBOX/err"; then
        fail "stderr should not mention '$1': $(cat "$SANDBOX/err")"
    fi
    return 0
}

# run_tests runs every test named in "$@" in its own subshell and exits with
# the suite's verdict.
run_tests() {
    for _t in "$@"; do
        TESTS_RUN=$((TESTS_RUN + 1))
        if ( SANDBOX=""; trap cssh_test_cleanup EXIT; "$_t" ); then
            printf '  ok    %s\n' "$_t"
        else
            printf '  FAIL  %s\n' "$_t"
            TESTS_FAILED=$((TESTS_FAILED + 1))
        fi
    done
    printf '\n%d test(s), %d failure(s)\n' "$TESTS_RUN" "$TESTS_FAILED"
    [ "$TESTS_FAILED" -eq 0 ] || exit 1
    exit 0
}
