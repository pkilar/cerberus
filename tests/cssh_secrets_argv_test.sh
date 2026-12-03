#!/usr/bin/env bash
# Tests that cssh keeps OIDC secrets out of the argv of the processes it starts.
#
# curl and jq are visible to every local user in /proc/<pid>/cmdline for as long
# as they run, so a refresh token, client secret, device code or bearer token
# passed as an argument is readable by anyone on a shared host. cssh therefore
# hands them over on a pipe instead: `curl -K -` reading a config built by
# _cssh_curl_cfg, and jq reading the token response from a file.
#
# The stub curl and the jq wrapper (tests/cssh_testlib.sh) record their argv and
# the config curl read from stdin separately, so each test asserts both halves:
# the secret is absent from argv AND present in the config (proving it was sent,
# not dropped).
#
#     bash tests/cssh_secrets_argv_test.sh
#     zsh  tests/cssh_secrets_argv_test.sh

# shellcheck disable=SC2329  # helpers are called from the test bodies run by run_tests
SUITE=cssh_secrets_argv_test
# shellcheck source-path=SCRIPTDIR
. "$(dirname -- "$0")/cssh_testlib.sh"

assert_not_in_argv() {
    if grep -Fq -- "$1" "$STUB_CURL_ARGV"; then
        fail "'$1' leaked into a child process's argv: $(grep -nF -- "$1" "$STUB_CURL_ARGV" | head -3)"
    fi
    return 0
}

assert_in_cfg() {
    grep -Fq -- "$1" "$STUB_CURL_CFG" || fail "'$1' never reached curl's config on stdin: $(cat "$STUB_CURL_CFG")"
}

# The silent-refresh path: refresh_token, client_secret and the new tokens that
# come back (cached via jq, then sent to /sign as a bearer header).
test_refresh_flow_keeps_secrets_off_argv() {
    setup
    oidc_env
    mint_cert "$SERVER_CERT" 300
    write_token_cache AT-OLD-111 RT-SECRET-123 -600
    run_cssh --sign-only --force host
    assert_ok
    assert_not_in_argv RT-SECRET-123
    assert_not_in_argv CS-SECRET-456
    assert_not_in_argv AT-NEW-789
    assert_not_in_argv RT-NEW-555
    assert_not_in_argv ID-NEW-000
    assert_in_cfg 'refresh_token=RT-SECRET-123'
    assert_in_cfg 'client_secret=CS-SECRET-456'
    assert_in_cfg 'Authorization: Bearer AT-NEW-789'
}

# The device flow: client_secret on the authorization request, device_code and
# client_secret while polling, then the freshly minted tokens.
test_device_flow_keeps_secrets_off_argv() {
    setup
    oidc_env
    mint_cert "$SERVER_CERT" 301
    run_cssh --sign-only --force host
    assert_ok
    assert_not_in_argv CS-SECRET-456
    assert_not_in_argv DC-SECRET-321
    assert_not_in_argv AT-NEW-789
    assert_not_in_argv RT-NEW-555
    assert_in_cfg 'client_secret=CS-SECRET-456'
    assert_in_cfg 'device_code=DC-SECRET-321'
    assert_in_cfg 'Authorization: Bearer AT-NEW-789'
}

# The device flow polls until the user approves. zsh prints the value of a
# variable re-declared with a bare `local` inside a loop, and that text would be
# captured along with the token: a second poll must not corrupt it.
test_device_flow_token_is_clean_after_pending_polls() {
    setup
    oidc_env
    mint_cert "$SERVER_CERT" 303
    STUB_PENDING_N=2
    export STUB_PENDING_N
    run_cssh --sign-only --force host
    assert_ok
    grep -Fxq 'header = "Authorization: Bearer AT-NEW-789"' "$STUB_CURL_CFG" \
        || fail "the bearer token sent to /sign was not exactly the minted one: $(cat "$STUB_CURL_CFG")"
}

# A cached, unexpired token goes straight to /sign.
test_sign_bearer_keeps_token_off_argv() {
    setup
    oidc_env
    mint_cert "$SERVER_CERT" 302
    write_token_cache AT-CACHED-111 RT-CACHED-222 3600
    run_cssh --sign-only --force host
    assert_ok
    assert_not_in_argv AT-CACHED-111
    assert_not_in_argv RT-CACHED-222
    assert_in_cfg 'Authorization: Bearer AT-CACHED-111'
}

# The cache-check probe that asks GET /policy whether a cached cert is stale.
test_policy_probe_keeps_token_off_argv() {
    setup
    oidc_env
    write_token_cache AT-CACHED-111 RT-CACHED-222 3600
    clear_logs
    fp=$(_cssh_policy_fingerprint "https://cerberus.test" "" oidc)
    [ "$fp" = fp ] || fail "expected the stub fingerprint, got '$fp'"
    assert_not_in_argv AT-CACHED-111
    assert_in_cfg 'Authorization: Bearer AT-CACHED-111'
}

# _cssh_curl_cfg: exact output, escaping, and refusal of anything that could end
# the quoted value early or start a new config line.
test_curl_cfg_helper_escapes_values() {
    got=$(_cssh_curl_cfg header 'Authorization: Bearer a"b\c d')
    want='header = "Authorization: Bearer a\"b\\c d"'
    [ "$got" = "$want" ] || fail "got [$got], want [$want]"
    got=$(_cssh_curl_cfg data-urlencode 'refresh_token=x y')
    [ "$got" = 'data-urlencode = "refresh_token=x y"' ] || fail "got [$got]"
    # A line break in the value would let it smuggle in further curl options.
    nl=$(printf 'a\nb')
    if _cssh_curl_cfg header "$nl" >/dev/null 2>&1; then
        fail "a value with a newline must be refused"
    fi
    cr=$(printf 'a\rb')
    if _cssh_curl_cfg header "$cr" >/dev/null 2>&1; then
        fail "a value with a carriage return must be refused"
    fi
    return 0
}

# The helper's output must be what a real curl parses back to the same bytes.
test_curl_cfg_helper_round_trips_through_real_curl() {
    [ -n "$REAL_CURL" ] || { printf '      skipped: no curl\n' >&2; return 0; }
    command -v python3 >/dev/null 2>&1 || { printf '      skipped: no python3\n' >&2; return 0; }
    setup
    py="$SANDBOX/echo.py"
    cat >"$py" <<'PY'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers()
        self.wfile.write(self.headers.get('X-Probe', '').encode())
    def log_message(self, *a): pass
s = http.server.HTTPServer(('127.0.0.1', 0), H)
print(s.server_address[1], flush=True)
s.handle_request()
PY
    # shellcheck disable=SC2312
    exec 3< <(python3 "$py")
    read -r port <&3
    probe='tok"en\with\\mixed "quotes"'
    body=$(_cssh_curl_cfg header "X-Probe: $probe" | "$REAL_CURL" -sS -K - "http://127.0.0.1:$port/")
    exec 3<&-
    [ "$body" = "$probe" ] || fail "server saw [$body], sent [$probe]"
}

run_tests \
    test_refresh_flow_keeps_secrets_off_argv \
    test_device_flow_keeps_secrets_off_argv \
    test_device_flow_token_is_clean_after_pending_polls \
    test_sign_bearer_keeps_token_off_argv \
    test_policy_probe_keeps_token_off_argv \
    test_curl_cfg_helper_escapes_values \
    test_curl_cfg_helper_round_trips_through_real_curl
