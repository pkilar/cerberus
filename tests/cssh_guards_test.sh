#!/usr/bin/env bash
# Tests for the refusals cssh makes before it trusts a file or a reply, and for
# the options that pin what ssh may authenticate with.
#
#  * The public key file is uploaded as is, so one holding a NUL byte is refused:
#    a NUL can hide the rest of the file from line-based checks.
#  * A /sign reply that is not a certificate is discarded, never installed.
#  * A cached certificate whose expiry cannot be read is re-signed, never reused.
#  * The plain-ssh path pins IdentitiesOnly and publickey authentication.
#  * CSSH_CERT_OUTPUT belongs to the renewal bridge and requires --sign-only.
#
#     bash tests/cssh_guards_test.sh
#     zsh  tests/cssh_guards_test.sh

# shellcheck disable=SC2329  # helpers are called from the test bodies run by run_tests
SUITE=cssh_guards_test
# shellcheck source-path=SCRIPTDIR
. "$(dirname -- "$0")/cssh_testlib.sh"

REAL_AWK=$(command -v awk)

# A cerberus-session already installed on this machine would stand in for the
# plain ssh path, so the tests of that path are skipped there.
INSTALLED_HELPER=$(command -v cerberus-session 2>/dev/null || true)

CERT_NAME=.ssh/id_ecdsa-cert.pub

assert_no_curl_calls() {
    [ ! -s "$STUB_CURL_URLS" ] || fail "curl must not have been called: $(cat "$STUB_CURL_URLS")"
}

assert_signed() {
    grep -q '/sign$' "$STUB_CURL_URLS" || fail "expected a signing request: $(cat "$SANDBOX/err")"
}

assert_not_signed() {
    if grep -q '/sign$' "$STUB_CURL_URLS"; then
        fail "expected the cached certificate to be reused"
    fi
    return 0
}

# ---------------------------------------------------------------------------
# Public key file
# ---------------------------------------------------------------------------

# append_nul_to_pubkey ends the key line, otherwise untouched, with a NUL byte.
append_nul_to_pubkey() {
    _line=$(cat "$PUBKEY")
    printf '%s\000\n' "$_line" >"$PUBKEY"
}

assert_pubkey_refused() {
    assert_rc 2
    assert_stderr_contains "is not a single-line public key"
    assert_no_curl_calls
    [ ! -e "$SANDBOX/$CERT_NAME" ] || fail "no certificate may be written"
}

test_pubkey_with_nul_byte_is_refused() {
    setup
    mint_cert "$SERVER_CERT" 600
    run_cssh --sign-only --force host.example.com
    assert_ok
    rm -f "$SANDBOX/$CERT_NAME"

    append_nul_to_pubkey
    run_cssh --sign-only --force host.example.com
    assert_pubkey_refused
}

# Some awk implementations treat a line as a C string. With one of those the
# line checks see a clean key, and only the size comparison can notice the NUL.
test_pubkey_nul_is_refused_when_awk_stops_at_nul() {
    setup
    mint_cert "$SERVER_CERT" 601
    cat >"$SANDBOX/bin/awk" <<STUB
#!/bin/sh
if [ "\$#" -eq 2 ] && [ -f "\$2" ]; then
    LC_ALL=C sed 's/\\x00.*//' "\$2" | "$REAL_AWK" "\$1"
    exit
fi
exec "$REAL_AWK" "\$@"
STUB
    chmod +x "$SANDBOX/bin/awk" || fail "could not make the awk stub executable"
    run_cssh --sign-only --force host.example.com
    assert_ok
    rm -f "$SANDBOX/$CERT_NAME"

    append_nul_to_pubkey
    run_cssh --sign-only --force host.example.com
    assert_pubkey_refused
}

# ---------------------------------------------------------------------------
# Server reply
# ---------------------------------------------------------------------------

test_unparseable_certificate_is_discarded() {
    setup
    printf 'not a certificate\n' >"$SERVER_CERT"
    run_cssh --sign-only --force host.example.com
    assert_signed
    assert_rc 1
    assert_stderr_contains "server returned unparseable certificate"
    [ ! -e "$SANDBOX/$CERT_NAME" ] || fail "the reply must not be installed as a certificate"
    _left=$(find "$SANDBOX/.ssh" -name 'id_ecdsa-cert.*')
    [ -z "$_left" ] || fail "nothing may be left behind: $_left"
}

test_unparseable_certificate_keeps_the_cached_one() {
    setup
    mint_cert "$SERVER_CERT" 610
    run_cssh --sign-only --force host.example.com
    assert_ok
    cp "$SANDBOX/$CERT_NAME" "$SANDBOX/before" || fail "could not copy the certificate"

    printf 'not a certificate\n' >"$SERVER_CERT"
    run_cssh --sign-only --force host.example.com
    assert_rc 1
    assert_stderr_contains "server returned unparseable certificate"
    cmp -s "$SANDBOX/before" "$SANDBOX/$CERT_NAME" || fail "the cached certificate was replaced"
}

# ---------------------------------------------------------------------------
# Cached certificate expiry
# ---------------------------------------------------------------------------

# prime_cache signs once and shows that the next call reuses the certificate, so
# that a later re-sign can only come from what the test changes. It leaves an
# ssh-keygen whose -L output goes through the sed script in STUB_KEYGEN_SED.
prime_cache() {
    mint_cert "$SERVER_CERT" "$1"
    cat >"$SANDBOX/bin/ssh-keygen" <<STUB
#!/bin/sh
if [ "\${1:-}" = "-L" ] && [ -n "\${STUB_KEYGEN_SED:-}" ]; then
    out=\$("$REAL_SSH_KEYGEN" "\$@") || exit
    printf '%s\n' "\$out" | sed -e "\$STUB_KEYGEN_SED"
    exit 0
fi
exec "$REAL_SSH_KEYGEN" "\$@"
STUB
    run_cssh --sign-only host.example.com
    assert_ok
    assert_signed
    run_cssh --sign-only host.example.com
    assert_ok
    assert_not_signed
}

test_unreadable_expiry_date_forces_a_resign() {
    setup
    prime_cache 620
    STUB_KEYGEN_SED='s/\(Valid: from .* to \).*/\1not-a-timestamp/'
    export STUB_KEYGEN_SED
    run_cssh --sign-only host.example.com
    assert_ok
    assert_signed
}

test_missing_valid_line_forces_a_resign() {
    setup
    prime_cache 630
    STUB_KEYGEN_SED='/Valid:/d'
    export STUB_KEYGEN_SED
    run_cssh --sign-only host.example.com
    assert_ok
    assert_signed
}

# ---------------------------------------------------------------------------
# ssh options
# ---------------------------------------------------------------------------

# assert_ssh_option connects through plain ssh and checks that the connecting
# call (not the `ssh -G` lookups) carries `-o <option>`.
assert_ssh_option() {
    if [ -n "$INSTALLED_HELPER" ]; then
        printf '      skipped: cerberus-session is installed at %s\n' "$INSTALLED_HELPER" >&2
        return 0
    fi
    mint_cert "$SERVER_CERT" "$2"
    run_cssh host.example.com
    assert_ok
    _connect=$(grep -v '^-G ' "$SSH_LOG")
    [ -n "$_connect" ] || fail "cssh did not run ssh"
    case " $_connect " in
        *" -o $1 "*) ;;
        *) fail "ssh was run without -o $1: $_connect" ;;
    esac
}

test_ssh_offers_only_configured_identities() {
    setup
    assert_ssh_option IdentitiesOnly=yes 640
}

test_ssh_authenticates_by_public_key_only() {
    setup
    assert_ssh_option PreferredAuthentications=publickey 641
}

# ---------------------------------------------------------------------------
# Renewal bridge output
# ---------------------------------------------------------------------------

test_cert_output_without_sign_only_is_refused() {
    setup
    mint_cert "$SERVER_CERT" 650
    CSSH_CERT_OUTPUT="$SANDBOX/renewed-cert.pub"
    export CSSH_CERT_OUTPUT

    run_cssh host.example.com
    assert_rc 2
    assert_stderr_contains "internal certificate output requires --sign-only"
    assert_no_curl_calls
    [ ! -e "$CSSH_CERT_OUTPUT" ] || fail "no certificate may be written"
    if grep -qv '^-G ' "$SSH_LOG"; then
        fail "ssh must not connect: $(cat "$SSH_LOG")"
    fi

    run_cssh --sign-only host.example.com
    assert_ok
    [ -s "$CSSH_CERT_OUTPUT" ] || fail "--sign-only should write to CSSH_CERT_OUTPUT"
}

run_tests \
    test_pubkey_with_nul_byte_is_refused \
    test_pubkey_nul_is_refused_when_awk_stops_at_nul \
    test_unparseable_certificate_is_discarded \
    test_unparseable_certificate_keeps_the_cached_one \
    test_unreadable_expiry_date_forces_a_resign \
    test_missing_valid_line_forces_a_resign \
    test_ssh_offers_only_configured_identities \
    test_ssh_authenticates_by_public_key_only \
    test_cert_output_without_sign_only_is_refused
