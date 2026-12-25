#!/usr/bin/env bash
# Tests for cssh's transport and output hygiene, and for the renewal bridge's
# non-interactive mode.
#
#  * https only. cssh sends bearer tokens and Kerberos negotiation to whatever
#    URL it is given and to whatever endpoints the IdP's discovery document names.
#    A non-https scheme is refused, and every curl call is pinned to https for the
#    request and any redirect (--proto / --proto-redir).
#  * Terminal safety. Text that comes from the server or the IdP (error bodies,
#    the device-flow URL and user code, cert principals) is printed to the user's
#    terminal, so control characters are stripped first: an escape sequence in an
#    error body must not be able to rewrite the screen. That includes the C1
#    controls (U+0080-U+009F, the byte pairs C2 80 .. C2 9F in UTF-8): some
#    terminals act on a bare CSI (C2 9B) or OSC (C2 9D) just like on ESC [ or ESC ].
#  * Bounded waiting. Every curl call carries --connect-timeout 10 --max-time 30
#    (the policy probe its own shorter limit), and the device flow clamps the
#    IdP's `interval` to 1..30 s and `expires_in` to 1..1800 s, so a slow or
#    hostile server or IdP cannot hang cssh or set its timers.
#  * Renewal. The renewal bridge runs cssh with CSSH_CERT_OUTPUT set while a
#    remote session is open. It must never start an interactive OIDC device flow,
#    or a remote peer that triggers renewals can spam login prompts on the
#    workstation; silent refresh is still allowed.
#
#     bash tests/cssh_https_terminal_test.sh
#     zsh  tests/cssh_https_terminal_test.sh

# shellcheck disable=SC2329  # helpers are called from the test bodies run by run_tests
SUITE=cssh_https_terminal_test
# shellcheck source-path=SCRIPTDIR
. "$(dirname -- "$0")/cssh_testlib.sh"

ESC=$(printf '\033')
BEL=$(printf '\007')
CR=$(printf '\r')

assert_no_curl_calls() {
    [ ! -s "$STUB_CURL_URLS" ] || fail "curl must not have been called: $(cat "$STUB_CURL_URLS")"
}

assert_url_not_called() {
    if grep -Fxq -- "$1" "$STUB_CURL_URLS"; then
        fail "curl must not have been called for $1"
    fi
    return 0
}

# stderr holds no C0 control character other than newline and tab, and no DEL.
assert_stderr_terminal_safe() {
    LC_ALL=C tr -d '\000-\010\013-\037\177' <"$SANDBOX/err" | cmp -s - "$SANDBOX/err" \
        || fail "stderr holds control characters: $(LC_ALL=C cat -v "$SANDBOX/err")"
}

# ---------------------------------------------------------------------------
# https only
# ---------------------------------------------------------------------------

test_cerberus_url_must_be_https() {
    setup
    mint_cert "$SERVER_CERT" 520
    CERBERUS_URL="http://cerberus.test"
    run_cssh --sign-only --force host
    assert_rc 2
    assert_stderr_contains "https"
    assert_no_curl_calls
}

test_url_flag_must_be_https() {
    setup
    mint_cert "$SERVER_CERT" 521
    for bad in http://cerberus.test ftp://cerberus.test cerberus.test:8443 file:///etc/passwd; do
        run_cssh --sign-only --force --url "$bad" host
        assert_rc 2
        assert_stderr_contains "https"
        assert_no_curl_calls
    done
    run_cssh --sign-only --force --url=http://cerberus.test host
    assert_rc 2
    assert_no_curl_calls
}

test_oidc_issuer_must_be_https() {
    setup
    mint_cert "$SERVER_CERT" 522
    oidc_env
    CSSH_OIDC_ISSUER="http://idp.test"
    run_cssh --sign-only --force host
    assert_rc 1
    assert_stderr_contains "https"
    assert_no_curl_calls
}

# A discovery document is IdP-controlled input: the endpoints it names receive
# the client secret, refresh token and device code.
test_discovered_endpoints_must_be_https() {
    setup
    oidc_env
    mint_cert "$SERVER_CERT" 500
    printf '%s\n' '{"device_authorization_endpoint":"https://idp.test/device","token_endpoint":"http://idp.test/token"}' \
        >"$SANDBOX/discovery.json"
    STUB_DISCOVERY_FILE="$SANDBOX/discovery.json"
    export STUB_DISCOVERY_FILE
    run_cssh --sign-only --force host
    assert_rc 1
    assert_stderr_contains "https"
    assert_url_not_called "http://idp.test/token"
    assert_url_not_called "https://idp.test/device"
}

# Every curl call pins both the request and any redirect to https.
test_every_curl_call_is_pinned_to_https() {
    setup
    oidc_env
    mint_cert "$SERVER_CERT" 501
    write_token_cache AT-OLD-111 RT-SECRET-123 -600
    run_cssh --sign-only --force host
    assert_ok
    calls=$(grep -c '^=== call$' "$STUB_CURL_ARGV")
    [ "$calls" -ge 3 ] || fail "expected discovery, refresh and sign calls, saw $calls"
    [ "$(grep -c '^--proto$' "$STUB_CURL_ARGV")" -eq "$calls" ] || fail "a curl call lacks --proto =https"
    [ "$(grep -c '^--proto-redir$' "$STUB_CURL_ARGV")" -eq "$calls" ] || fail "a curl call lacks --proto-redir =https"
    [ "$(grep -c '^=https$' "$STUB_CURL_ARGV")" -eq $((calls * 2)) ] || fail "--proto/--proto-redir must be =https"
    # The policy probe is a separate code path.
    clear_logs
    fp=$(_cssh_policy_fingerprint "https://cerberus.test" "" oidc)
    [ "$fp" = fp ] || fail "policy probe returned '$fp'"
    grep -Fxq -- '--proto-redir' "$STUB_CURL_ARGV" || fail "the policy probe lacks --proto-redir"
}

# ---------------------------------------------------------------------------
# No curlrc
# ---------------------------------------------------------------------------

# curl reads ~/.curlrc (or the one under CURL_HOME or XDG_CONFIG_HOME) unless -q
# is its first argument, and such a file can switch off certificate checking,
# follow redirects or set a proxy.

# assert_curl_calls_skip_curlrc: every curl call logged so far has -q first.
assert_curl_calls_skip_curlrc() {
    awk 'first { if ($0 != "-q") bad = 1; first = 0 }
         /^=== call$/ { first = 1 }
         END { exit bad }' "$STUB_CURL_ARGV" \
        || fail "a curl call does not start with -q: $(grep -A1 '^=== call$' "$STUB_CURL_ARGV" | tr '\n' ' ')"
}

assert_url_called() {
    grep -Fxq -- "$1" "$STUB_CURL_URLS" || fail "expected a curl call for $1: $(cat "$STUB_CURL_URLS")"
}

test_kerberos_curl_calls_skip_curlrc() {
    setup
    mint_cert "$SERVER_CERT" 540
    run_cssh --sign-only --force host
    assert_ok
    assert_url_called https://cerberus.test/sign
    assert_curl_calls_skip_curlrc
    run_cssh --sign-only host   # cached: the policy probe
    assert_ok
    assert_url_called https://cerberus.test/policy
    assert_curl_calls_skip_curlrc
}

test_device_flow_curl_calls_skip_curlrc() {
    setup
    oidc_env
    mint_cert "$SERVER_CERT" 541
    run_cssh --sign-only --force host
    assert_ok
    assert_url_called https://idp.test/.well-known/openid-configuration
    assert_url_called https://idp.test/device
    assert_url_called https://idp.test/token
    assert_url_called https://cerberus.test/sign
    assert_curl_calls_skip_curlrc
    run_cssh --sign-only host   # cached: the policy probe with a bearer token
    assert_ok
    assert_url_called https://cerberus.test/policy
    assert_curl_calls_skip_curlrc
}

test_refresh_curl_calls_skip_curlrc() {
    setup
    oidc_env
    mint_cert "$SERVER_CERT" 542
    write_token_cache AT-OLD-111 RT-SECRET-123 -600
    run_cssh --sign-only --force host
    assert_ok
    assert_url_called https://idp.test/token
    assert_curl_calls_skip_curlrc
}

# Reads cssh.sh itself, so that a call added later cannot leave -q out. A line
# that names curl as a word, outside a comment, has to be `curl -q ...`, or
# `curl "$@"` after a `set -- -q ...` in the same command substitution.
test_every_curl_call_site_in_the_source_starts_with_q() {
    _bad=$(awk '
        /^[[:space:]]*#/ { next }
        /\$\($/ { q = 0 }
        /(^|[;&|({[:space:]])set -- / && !/set -- "\$@"/ { q = /set -- -q([[:space:]]|$)/ }
        /(^|[^A-Za-z0-9_.-])curl($|[^A-Za-z0-9_.=-])/ {
            sites++
            if ($0 ~ /(^|[^A-Za-z0-9_.-])curl -q([[:space:]]|$)/) next
            if (q && $0 ~ /(^|[[:space:]])curl "\$@"/) next
            printf "line %d: %s\n", NR, $0
            bad = 1
        }
        END { if (sites < 6) { print "found only " sites + 0 " curl call sites"; bad = 1 } exit bad }
    ' "$CSSH_SH") || fail "$_bad"
}

# ---------------------------------------------------------------------------
# Terminal safety
# ---------------------------------------------------------------------------

test_signing_error_body_is_stripped() {
    setup
    mint_cert "$SERVER_CERT" 523
    printf '{"error":"denied \\u001b[31mRED\\u001b]0;pwned\\u0007 end\\r"}\n' >"$SANDBOX/body"
    STUB_SIGN_BODY_FILE="$SANDBOX/body"
    STUB_SIGN_CODE=403
    export STUB_SIGN_BODY_FILE STUB_SIGN_CODE
    run_cssh --sign-only --force host
    assert_rc 1
    assert_stderr_contains "denied"
    assert_stderr_contains "RED"
    assert_stderr_terminal_safe
}

# A body that is not JSON is printed as is: strip that too.
test_signing_raw_body_is_stripped() {
    setup
    mint_cert "$SERVER_CERT" 524
    printf 'oops %s[2J%s]0;pwned%s line2%s\n' "$ESC" "$ESC" "$BEL" "$CR" >"$SANDBOX/body"
    STUB_SIGN_BODY_FILE="$SANDBOX/body"
    STUB_SIGN_CODE=502
    export STUB_SIGN_BODY_FILE STUB_SIGN_CODE
    run_cssh --sign-only --force host
    assert_rc 1
    assert_stderr_contains "oops"
    assert_stderr_contains "line2"
    assert_stderr_terminal_safe
}

test_device_flow_prompt_is_stripped() {
    setup
    oidc_env
    mint_cert "$SERVER_CERT" 502
    printf '{"device_code":"DC-SECRET-321","user_code":"AB\\u001b[2JCD-EF\\u0007GH","verification_uri":"https://idp.test/act\\u001b]0;pwned\\u0007ivate","verification_uri_complete":"https://idp.test/act?c=\\u001b[31mX","interval":0,"expires_in":60}\n' \
        >"$SANDBOX/device.json"
    STUB_DEVICE_FILE="$SANDBOX/device.json"
    export STUB_DEVICE_FILE
    run_cssh --sign-only --force host
    assert_ok
    assert_stderr_contains "open this URL"
    assert_stderr_contains "ABCD-EFGH"
    assert_stderr_terminal_safe
}

test_idp_error_description_is_stripped() {
    setup
    mint_cert "$SERVER_CERT" 525
    oidc_env
    printf '{"error":"invalid_client","error_description":"bad \\u001b[31mclient\\u0007"}\n' >"$SANDBOX/device.json"
    STUB_DEVICE_FILE="$SANDBOX/device.json"
    STUB_DEVICE_CODE=400
    export STUB_DEVICE_FILE STUB_DEVICE_CODE
    run_cssh --sign-only --force host
    assert_rc 1
    assert_stderr_contains "device authorization request failed"
    assert_stderr_contains "bad"
    assert_stderr_terminal_safe
}

# locales_to_try prints the C locale plus any UTF-8 locale this machine has.
locales_to_try() {
    printf '%s\n' C
    for _l in C.UTF-8 C.utf8 en_US.UTF-8 en_US.utf8; do
        if locale -a 2>/dev/null | grep -Fxq -- "$_l"; then printf '%s\n' "$_l"; fi
    done
}

# clean_bytes <printf-format>: run _cssh_clean over the bytes the format makes,
# under the given locale ($1), leaving the result in $SANDBOX/clean.
clean_bytes() {
    (
        LC_ALL=$1
        export LC_ALL
        printf "$2" | _cssh_clean >"$SANDBOX/clean"
    )
}

# The C1 controls survive a filter that only knows ESC-based sequences.
test_clean_removes_utf8_c1_controls() {
    setup
    for loc in $(locales_to_try); do
        # CSI (C2 9B) and OSC (C2 9D) sequences, the latter ended by BEL and by ST (C2 9C).
        clean_bytes "$loc" 'a\302\2332Jb\302\2350;pwned\007c\302\2350;pwned\302\234d\n'
        [ "$(cat "$SANDBOX/clean")" = "abcd" ] || fail "[$loc] C1 sequences survived: $(LC_ALL=C od -An -c "$SANDBOX/clean")"
        # Every C1 control, alone at the end of a line (a CSI would otherwise take the next character as its final byte).
        for hex in 80 81 84 85 8d 8e 8f 90 98 9b 9c 9d 9e 9f; do
            clean_bytes "$loc" "x\\302\\$(printf '%03o' "0x$hex")\\n"
            [ "$(cat "$SANDBOX/clean")" = "x" ] || fail "[$loc] C2 $hex survived: $(LC_ALL=C od -An -c "$SANDBOX/clean")"
        done
    done
}

# Other UTF-8 text is not touched: e-acute is C3 A9, the euro sign E2 82 AC (it
# contains byte 82), and an emoji is four bytes that include 9F and 98.
test_clean_keeps_other_utf8_text() {
    setup
    for loc in $(locales_to_try); do
        printf 'caf\303\251 \342\202\254 \360\237\230\200 \302\240end\n' >"$SANDBOX/want"
        clean_bytes "$loc" 'caf\303\251 \342\202\254 \360\237\230\200 \302\240end\n'
        cmp -s "$SANDBOX/want" "$SANDBOX/clean" \
            || fail "[$loc] UTF-8 text changed: $(LC_ALL=C od -An -c "$SANDBOX/clean")"
    done
}

# End to end: a C1 CSI/OSC in a server error body does not reach stderr.
test_signing_error_body_c1_is_stripped() {
    setup
    mint_cert "$SERVER_CERT" 526
    printf '{"error":"denied \\u009b2J \\u009d0;pwned\\u009c end caf\\u00e9"}\n' >"$SANDBOX/body"
    STUB_SIGN_BODY_FILE="$SANDBOX/body"
    STUB_SIGN_CODE=403
    export STUB_SIGN_BODY_FILE STUB_SIGN_CODE
    run_cssh --sign-only --force host
    assert_rc 1
    assert_stderr_contains "denied"
    assert_stderr_contains "end caf"
    LC_ALL=C od -An -c "$SANDBOX/err" | grep -Fq '302 233' && fail "C2 9B reached stderr"
    LC_ALL=C od -An -c "$SANDBOX/err" | grep -Fq '302 235' && fail "C2 9D reached stderr"
    return 0
}

# ---------------------------------------------------------------------------
# The filter's output holds no C1 control however the input was arranged
# ---------------------------------------------------------------------------

# bytes_of <file>: the file as space-padded hex bytes, e.g. " c2 9b 0a ".
bytes_of() {
    printf ' %s ' "$(LC_ALL=C od -An -v -tx1 "$1" | tr -s ' \n' '  ' | sed -e 's/^ *//' -e 's/ *$//')"
}

# assert_filtered <file> <variant>: no ESC, no C0 or DEL byte other than the ones
# the variant keeps (tab, and newline for "keep"), and no C2 80 .. C2 9F pair.
assert_filtered() {
    local hex
    hex=$(bytes_of "$1")
    case "$hex" in
        *' 1b '*) fail "[$2] ESC in the output:$hex" ;;
        *' c2 '[89]?' '*) fail "[$2] C1 control in the output:$hex" ;;
    esac
    if printf '%s' "$hex" | grep -Eq ' (0[0-8]|0[b-f]|1[0-9a-f]|7f) '; then
        fail "[$2] C0 or DEL byte in the output:$hex"
    fi
    if [ "$2" = line ]; then
        case "$hex" in *' 0a '*) fail "[line] newline in the output:$hex" ;; esac
    fi
    return 0
}

# clean_variant <keep|line> <printf-format>: run the filter over the bytes the
# format makes; result in $SANDBOX/clean.
clean_variant() {
    if [ "$1" = line ]; then
        printf "$2" | _cssh_clean_line >"$SANDBOX/clean"
    else
        printf "$2" | _cssh_clean >"$SANDBOX/clean"
    fi
}

# A C0 byte between the two bytes of a pair is deleted by the C0 pass; if the C1
# pass ran first, the pair would be assembled after it.
test_clean_c0_between_c1_bytes() {
    setup
    for v in keep line; do
        clean_variant "$v" 'x\302\001\233y\n'
        assert_filtered "$SANDBOX/clean" "$v"
        clean_variant "$v" 'x\302\033\233y\n'
        assert_filtered "$SANDBOX/clean" "$v"
        clean_variant "$v" 'x\302\033[2J\233y\n'
        assert_filtered "$SANDBOX/clean" "$v"
    done
}

# Removing the inner pair of C2 C2 9B 9B leaves a new C2 9B.
test_clean_nested_c1_pairs() {
    setup
    for v in keep line; do
        clean_variant "$v" 'x\302\302\302\233\233\233y\n'
        assert_filtered "$SANDBOX/clean" "$v"
        clean_variant "$v" 'x\302\302\233\233y\n'
        assert_filtered "$SANDBOX/clean" "$v"
    done
}

# sed works a line at a time, and the one-line variant joins the lines: a pair
# split by a newline must not be assembled by that join.
test_clean_line_variant_joins_split_pair() {
    setup
    clean_variant line 'x\302\n\233y\n'
    assert_filtered "$SANDBOX/clean" line
    clean_variant line 'x\302\n\302\n\233\n\233y'
    assert_filtered "$SANDBOX/clean" line
    # The multi-line variant keeps the newline, so the two bytes stay apart.
    clean_variant keep 'x\302\n\233y\n'
    assert_filtered "$SANDBOX/clean" keep
}

# Whatever the bytes, nothing the filter promises to remove comes out. The input
# is random but drawn from an alphabet of the bytes that matter, so that pairs,
# ESC and newlines meet often.
test_clean_random_input_property() {
    setup
    local i fmt
    i=0
    while [ "$i" -lt 200 ]; do
        i=$((i + 1))
        fmt=$(LC_ALL=C od -An -v -tu1 -N64 /dev/urandom | LC_ALL=C awk '
            BEGIN { split("302 233 235 234 200 237 001 012 033 133 011 141 007 177", A, " "); n = 14 }
            { for (k = 1; k <= NF; k++) printf "\\%s", A[$k % n + 1] }')
        clean_variant keep "$fmt"
        assert_filtered "$SANDBOX/clean" keep
        clean_variant line "$fmt"
        assert_filtered "$SANDBOX/clean" line
    done
}

# ---------------------------------------------------------------------------
# Bounded waiting
# ---------------------------------------------------------------------------

# assert_curl_calls_bounded <connect-timeout> <max-time> [min-calls]: every curl
# call in the argv log carries both flags with those values.
assert_curl_calls_bounded() {
    local n
    n=$(awk -v ct="$1" -v mt="$2" '
        function check() { if (!have_ct || !have_mt) { bad++; print "unbounded call " n ": " args > "/dev/stderr" } }
        /^=== call$/ { if (inc) check(); inc = 1; n++; have_ct = 0; have_mt = 0; prev = ""; args = ""; next }
        /^=== jq$/   { if (inc) check(); inc = 0; next }
        inc {
            args = args " " $0
            if (prev == "--connect-timeout" && $0 == ct) have_ct = 1
            if (prev == "--max-time" && $0 == mt) have_mt = 1
            prev = $0
        }
        END { if (inc) check(); print n + 0; if (bad) exit 1 }
    ' "$STUB_CURL_ARGV" 2>"$SANDBOX/awk-err") || fail "a curl call lacks --connect-timeout $1 --max-time $2: $(cat "$SANDBOX/awk-err")"
    [ "$n" -ge "${3:-1}" ] || fail "expected at least ${3:-1} curl call(s), saw $n"
}

test_kerberos_sign_curl_calls_are_bounded() {
    setup
    mint_cert "$SERVER_CERT" 530
    run_cssh --sign-only --force host
    assert_ok
    assert_curl_calls_bounded 10 30 1
}

# Discovery, device authorization, the token poll and /sign.
test_device_flow_curl_calls_are_bounded() {
    setup
    oidc_env
    mint_cert "$SERVER_CERT" 531
    run_cssh --sign-only --force host
    assert_ok
    assert_curl_calls_bounded 10 30 4
}

# Discovery, the refresh and /sign.
test_refresh_curl_calls_are_bounded() {
    setup
    oidc_env
    mint_cert "$SERVER_CERT" 532
    write_token_cache AT-OLD-111 RT-SECRET-123 -600
    run_cssh --sign-only --force host
    assert_ok
    assert_curl_calls_bounded 10 30 3
}

# The policy probe keeps a shorter limit of its own.
test_policy_probe_keeps_its_short_limit() {
    setup
    clear_logs
    fp=$(_cssh_policy_fingerprint "https://cerberus.test" "" kerberos)
    [ "$fp" = fp ] || fail "policy probe returned '$fp'"
    assert_curl_calls_bounded 5 5 1
}

# device_flow_never_approved <interval-json> <expires_in-json>: an IdP that hands
# out the given timers and never approves. Leaves cssh's result in CSSH_RC, the
# sleeps in $STUB_SLEEP_LOG and the (fake) seconds that passed in
# $STUB_CLOCK_OFFSET.
device_flow_never_approved() {
    oidc_env
    mint_cert "$SERVER_CERT" 533
    printf '{"device_code":"DC-SECRET-321","user_code":"ABCD-EFGH","verification_uri":"https://idp.test/activate","interval":%s,"expires_in":%s}\n' \
        "$1" "$2" >"$SANDBOX/device.json"
    STUB_DEVICE_FILE="$SANDBOX/device.json"
    STUB_PENDING_N=1000000
    export STUB_DEVICE_FILE STUB_PENDING_N
    run_cssh --sign-only --force host
    assert_rc 1
    assert_stderr_contains "expired before authorization"
}

max_sleep() { sort -n "$STUB_SLEEP_LOG" | tail -n 1; }
first_sleep() { head -n 1 "$STUB_SLEEP_LOG"; }
elapsed() { cat "$STUB_CLOCK_OFFSET"; }

# An absurd interval and lifetime from the IdP are cut to 30 s and 1800 s. (The
# fake clock runs on top of the real one, so a slow machine ends a little early:
# the lower bounds leave a minute of slack, still far from any unclamped value.)
test_device_flow_timers_are_clamped() {
    setup
    device_flow_never_approved 999999 99999999
    [ "$(max_sleep)" -le 30 ] || fail "poll interval not clamped: slept $(max_sleep) s"
    [ "$(elapsed)" -ge 1740 ] && [ "$(elapsed)" -le 1830 ] \
        || fail "device code lifetime not clamped to 1800 s: gave up after $(elapsed) s"
}

# Anything that is not a plain number falls back to 5 s and 300 s.
test_device_flow_non_numeric_timers_use_defaults() {
    setup
    device_flow_never_approved '"soon"' '"later"'
    [ "$(first_sleep)" = 5 ] || fail "non-numeric interval slept $(first_sleep) s, want 5"
    [ "$(elapsed)" -ge 240 ] && [ "$(elapsed)" -le 305 ] \
        || fail "non-numeric expires_in: gave up after $(elapsed) s, want 300"
}

test_device_flow_negative_interval_uses_default() {
    setup
    device_flow_never_approved -3 20
    [ "$(first_sleep)" = 5 ] || fail "negative interval slept $(first_sleep) s, want 5"
}

# Zero would poll in a tight loop; one second is the floor. The lifetime has one too.
test_device_flow_timer_floors() {
    setup
    device_flow_never_approved 0 0
    [ "$(first_sleep)" = 1 ] || fail "zero interval slept $(first_sleep) s, want 1"
    [ "$(elapsed)" -le 2 ] || fail "zero expires_in: gave up after $(elapsed) s, want about 1"
}

# slow_down adds 5 s, but never past the ceiling.
test_device_flow_slow_down_stays_under_the_ceiling() {
    setup
    oidc_env
    mint_cert "$SERVER_CERT" 534
    printf '{"device_code":"DC-SECRET-321","user_code":"ABCD-EFGH","verification_uri":"https://idp.test/activate","interval":28,"expires_in":400}\n' \
        >"$SANDBOX/device.json"
    STUB_DEVICE_FILE="$SANDBOX/device.json"
    STUB_TOKEN_ERROR=slow_down
    export STUB_DEVICE_FILE STUB_TOKEN_ERROR
    run_cssh --sign-only --force host
    [ "$CSSH_RC" -ne 0 ] || fail "an IdP that only says slow_down must not yield a certificate"
    [ "$(max_sleep)" -le 30 ] || fail "slow_down pushed the interval to $(max_sleep) s"
}

# ---------------------------------------------------------------------------
# Renewal bridge: never an interactive login
# ---------------------------------------------------------------------------

# bridge_cssh runs cssh the way cerberus-session does.
bridge_cssh() {
    CSSH_CERT_OUTPUT="$SANDBOX/renewed-cert.pub"
    export CSSH_CERT_OUTPUT
    run_cssh --force --sign-only --pubkey "$PUBKEY" --url "https://cerberus.test" --principals alice
}

test_renewal_without_a_token_does_not_start_the_device_flow() {
    setup
    oidc_env
    mint_cert "$SERVER_CERT" 510
    bridge_cssh
    assert_rc 1
    assert_url_not_called "https://idp.test/device"
    assert_stderr_lacks "open this URL"
    assert_stderr_contains "interactive"
    [ ! -e "$SANDBOX/renewed-cert.pub" ] || fail "no certificate should have been written"
}

test_renewal_refreshes_silently_when_it_can() {
    setup
    oidc_env
    mint_cert "$SERVER_CERT" 511
    write_token_cache AT-OLD-111 RT-SECRET-123 -600
    bridge_cssh
    assert_ok
    assert_url_not_called "https://idp.test/device"
    [ -s "$SANDBOX/renewed-cert.pub" ] || fail "the renewed certificate was not written"
}

test_renewal_does_not_fall_back_to_the_device_flow_when_refresh_fails() {
    setup
    oidc_env
    mint_cert "$SERVER_CERT" 512
    write_token_cache AT-OLD-111 RT-SECRET-123 -600
    STUB_REFRESH_CODE=400
    export STUB_REFRESH_CODE
    bridge_cssh
    assert_rc 1
    assert_url_not_called "https://idp.test/device"
    assert_stderr_lacks "open this URL"
}

# The 401 retry in the sign path also refreshes; it must not start a login either.
test_renewal_401_retry_does_not_start_the_device_flow() {
    setup
    oidc_env
    mint_cert "$SERVER_CERT" 513
    write_token_cache AT-CACHED-111 RT-SECRET-123 3600
    STUB_SIGN_CODE=401
    STUB_REFRESH_CODE=400
    export STUB_SIGN_CODE STUB_REFRESH_CODE
    bridge_cssh
    assert_rc 1
    assert_url_not_called "https://idp.test/device"
}

# Outside the bridge the same missing token still prompts, as before.
test_normal_use_still_starts_the_device_flow() {
    setup
    oidc_env
    mint_cert "$SERVER_CERT" 514
    run_cssh --force --sign-only host
    assert_ok
    assert_stderr_contains "open this URL"
}

run_tests \
    test_cerberus_url_must_be_https \
    test_url_flag_must_be_https \
    test_oidc_issuer_must_be_https \
    test_discovered_endpoints_must_be_https \
    test_every_curl_call_is_pinned_to_https \
    test_kerberos_curl_calls_skip_curlrc \
    test_device_flow_curl_calls_skip_curlrc \
    test_refresh_curl_calls_skip_curlrc \
    test_every_curl_call_site_in_the_source_starts_with_q \
    test_signing_error_body_is_stripped \
    test_signing_raw_body_is_stripped \
    test_device_flow_prompt_is_stripped \
    test_idp_error_description_is_stripped \
    test_kerberos_sign_curl_calls_are_bounded \
    test_device_flow_curl_calls_are_bounded \
    test_refresh_curl_calls_are_bounded \
    test_policy_probe_keeps_its_short_limit \
    test_device_flow_timers_are_clamped \
    test_device_flow_non_numeric_timers_use_defaults \
    test_device_flow_negative_interval_uses_default \
    test_device_flow_timer_floors \
    test_device_flow_slow_down_stays_under_the_ceiling \
    test_clean_removes_utf8_c1_controls \
    test_clean_keeps_other_utf8_text \
    test_signing_error_body_c1_is_stripped \
    test_clean_c0_between_c1_bytes \
    test_clean_nested_c1_pairs \
    test_clean_line_variant_joins_split_pair \
    test_clean_random_input_property \
    test_renewal_without_a_token_does_not_start_the_device_flow \
    test_renewal_refreshes_silently_when_it_can \
    test_renewal_does_not_fall_back_to_the_device_flow_when_refresh_fails \
    test_renewal_401_retry_does_not_start_the_device_flow \
    test_normal_use_still_starts_the_device_flow
