#!/usr/bin/env bash
# Tests for cssh's argument parsing and for what it does to the key directory.
#
#  * A value-taking option given with no value (`cssh --pubkey`) used to spin
#    forever: `shift 2` fails with one argument left, the arguments never shrink,
#    and the parse loop never ends. It must be a usage error (exit 2).
#  * When cssh generates a first key it chmods the key's directory to 700. It must
#    do that only for a directory it just created: a pre-existing /srv/shared or
#    `.` is not cssh's to tighten.
#  * The key file cssh uploads must be a public key. `--pubkey ~/.ssh/mykey` (the
#    private half) used to be read and sent to the server; the path must end in
#    .pub and the file must hold exactly one `<type> <base64> [comment]` line.
#
#     bash tests/cssh_argparse_test.sh
#     zsh  tests/cssh_argparse_test.sh

# shellcheck disable=SC2329  # helpers are called from the test bodies run by run_tests
SUITE=cssh_argparse_test
# shellcheck source-path=SCRIPTDIR
. "$(dirname -- "$0")/cssh_testlib.sh"

# The shell running this suite; the hang tests start a fresh one under timeout.
THIS_SHELL=bash
[ -z "${ZSH_VERSION:-}" ] || THIS_SHELL=zsh

# run_cssh_bounded <args...>: run cssh in a fresh shell of the same kind, killed
# after 10 seconds so a regression to the infinite loop fails instead of hanging
# CI. Sets CSSH_RC (124 means it was killed).
run_cssh_bounded() {
    clear_logs
    timeout 10 "$THIS_SHELL" -c '. "$1"; shift; cssh "$@"' cssh "$CSSH_SH" "$@" \
        >"$SANDBOX/out" 2>"$SANDBOX/err" </dev/null
    CSSH_RC=$?
    [ "$CSSH_RC" -ne 124 ] || fail "cssh $* did not return within 10s (infinite loop)"
    return 0
}

assert_missing_value_is_usage_error() {
    setup
    run_cssh_bounded "$1"
    assert_rc 2
    assert_stderr_contains "$1 requires a value"
}

test_pubkey_without_value() { assert_missing_value_is_usage_error --pubkey; }
test_principals_without_value() { assert_missing_value_is_usage_error --principals; }
test_url_without_value() { assert_missing_value_is_usage_error --url; }
test_cacert_without_value() { assert_missing_value_is_usage_error --cacert; }

# A value-taking option that does have its value still works, including when it
# is the last cssh option before the host.
test_option_with_value_still_parses() {
    setup
    mint_cert "$SERVER_CERT" 400
    run_cssh_bounded --sign-only --principals alice --url https://cerberus.test --cacert /nonexistent host
    assert_ok
}

mode_of() {
    stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"
}

# A key directory that already exists keeps its mode when cssh generates the key.
test_existing_key_directory_keeps_its_mode() {
    setup
    mint_cert "$SERVER_CERT" 401
    mkdir "$SANDBOX/shared" && chmod 755 "$SANDBOX/shared" || fail "could not stage the directory"
    CSSH_PUBKEY="$SANDBOX/shared/id_ecdsa.pub"
    run_cssh --sign-only host
    assert_ok
    [ -s "$SANDBOX/shared/id_ecdsa.pub" ] || fail "no key was generated"
    [ "$(mode_of "$SANDBOX/shared")" = 755 ] || fail "pre-existing directory is now mode $(mode_of "$SANDBOX/shared")"
}

# The same when the key path has no directory part, so dirname is ".".
test_current_directory_keeps_its_mode() {
    setup
    mint_cert "$SERVER_CERT" 402
    mkdir "$SANDBOX/work" && chmod 755 "$SANDBOX/work" || fail "could not stage the directory"
    cd "$SANDBOX/work" || fail "cd failed"
    CSSH_PUBKEY="id_ecdsa.pub"
    run_cssh --sign-only host
    assert_ok
    [ -s "id_ecdsa.pub" ] || fail "no key was generated"
    [ "$(mode_of "$SANDBOX/work")" = 755 ] || fail "current directory is now mode $(mode_of "$SANDBOX/work")"
}

# A directory cssh creates for the key is private.
test_created_key_directory_is_private() {
    setup
    mint_cert "$SERVER_CERT" 403
    CSSH_PUBKEY="$SANDBOX/newdir/id_ecdsa.pub"
    run_cssh --sign-only host
    assert_ok
    [ -s "$SANDBOX/newdir/id_ecdsa.pub" ] || fail "no key was generated"
    [ "$(mode_of "$SANDBOX/newdir")" = 700 ] || fail "created directory is mode $(mode_of "$SANDBOX/newdir"), want 700"
}

# With no key at the default path, cssh generates an ECDSA P-384 key at
# ~/.ssh/id_ecdsa (CNSA 1.0), never ed25519.
test_autogen_creates_ecdsa_p384_at_default_path() {
    setup
    mint_cert "$SERVER_CERT" 404
    rm -f "$SANDBOX/.ssh/"id_*
    unset CSSH_PUBKEY
    run_cssh --sign-only host
    assert_ok
    [ -s "$SANDBOX/.ssh/id_ecdsa" ] && [ -s "$SANDBOX/.ssh/id_ecdsa.pub" ] || fail "no ~/.ssh/id_ecdsa was generated"
    [ ! -e "$SANDBOX/.ssh/id_ed25519" ] || fail "an ed25519 key was generated"
    local info
    info=$("$REAL_SSH_KEYGEN" -l -f "$SANDBOX/.ssh/id_ecdsa.pub") || fail "ssh-keygen -l failed"
    case "$info" in
        "384 "*"(ECDSA)") ;;
        *) fail "generated key is not ECDSA P-384: $info" ;;
    esac
}

assert_nothing_sent() {
    [ ! -s "$STUB_CURL_URLS" ] || fail "curl must not have been called: $(cat "$STUB_CURL_URLS")"
    if grep -Fq -- 'PRIVATE KEY' "$STUB_CURL_ARGV" "$STUB_CURL_CFG"; then
        fail "private key material reached curl"
    fi
    return 0
}

# stage_privkey <name>: put a private key at $SANDBOX/<name>, so that a test
# for $SANDBOX/<name>.pub is refused for the content it names and not because
# the matching private key is missing.
stage_privkey() {
    cp "$SANDBOX/.ssh/id_ecdsa" "$SANDBOX/$1" || fail "could not stage a private key"
}

# A path that does not end in .pub is refused before anything is sent: it is the
# private key, or at least not something to upload.
test_pubkey_flag_without_pub_suffix_is_refused() {
    setup
    mint_cert "$SERVER_CERT" 410
    run_cssh --sign-only --force --pubkey "$SANDBOX/.ssh/id_ecdsa" host
    assert_rc 2
    assert_stderr_contains ".pub"
    assert_nothing_sent
}

test_env_pubkey_without_pub_suffix_is_refused() {
    setup
    mint_cert "$SERVER_CERT" 411
    CSSH_PUBKEY="$SANDBOX/.ssh/id_ecdsa"
    run_cssh --sign-only --force host
    assert_rc 2
    assert_stderr_contains ".pub"
    assert_nothing_sent
}

# A .pub name does not make the content a public key.
test_pub_file_holding_a_private_key_is_refused() {
    setup
    mint_cert "$SERVER_CERT" 412
    stage_privkey stolen
    cp "$SANDBOX/.ssh/id_ecdsa" "$SANDBOX/stolen.pub" || fail "could not stage the file"
    run_cssh --sign-only --force --pubkey "$SANDBOX/stolen.pub" host
    assert_rc 2
    assert_stderr_contains "public key"
    assert_nothing_sent
}

test_pub_file_with_two_lines_is_refused() {
    setup
    mint_cert "$SERVER_CERT" 413
    stage_privkey two
    { cat "$PUBKEY"; cat "$PUBKEY"; } >"$SANDBOX/two.pub" || fail "could not stage the file"
    run_cssh --sign-only --force --pubkey "$SANDBOX/two.pub" host
    assert_rc 2
    assert_stderr_contains "public key"
    assert_nothing_sent
}

# One valid line followed by a private key is two lines, and mentions PRIVATE KEY.
test_pub_file_with_a_private_key_appended_is_refused() {
    setup
    mint_cert "$SERVER_CERT" 414
    stage_privkey mixed
    { cat "$PUBKEY"; cat "$SANDBOX/.ssh/id_ecdsa"; } >"$SANDBOX/mixed.pub" || fail "could not stage the file"
    run_cssh --sign-only --force --pubkey "$SANDBOX/mixed.pub" host
    assert_rc 2
    assert_nothing_sent
}

test_pub_file_that_is_not_a_key_line_is_refused() {
    setup
    mint_cert "$SERVER_CERT" 415
    stage_privkey junk
    printf 'hello\n' >"$SANDBOX/junk.pub" || fail "could not stage the file"
    run_cssh --sign-only --force --pubkey "$SANDBOX/junk.pub" host
    assert_rc 2
    assert_nothing_sent
    printf 'ecdsa-sha2-nistp384 AAAA\001AAAA\n' >"$SANDBOX/junk.pub" || fail "could not stage the file"
    run_cssh --sign-only --force --pubkey "$SANDBOX/junk.pub" host
    assert_rc 2
    assert_nothing_sent
}

test_pub_path_that_is_a_directory_is_refused() {
    setup
    mint_cert "$SERVER_CERT" 416
    stage_privkey dir
    mkdir "$SANDBOX/dir.pub" || fail "could not stage the directory"
    run_cssh --sign-only --force --pubkey "$SANDBOX/dir.pub" host
    assert_nothing_sent
    [ "$CSSH_RC" -ne 0 ] || fail "a directory was accepted as the public key"
}

# The normal case is untouched: a public key with its trailing newline, with and
# without a comment, and one without the trailing newline.
test_normal_pub_file_still_signs() {
    setup
    mint_cert "$SERVER_CERT" 417
    run_cssh --sign-only --force --pubkey "$PUBKEY" host
    assert_ok
    grep -Fxq 'https://cerberus.test/sign' "$STUB_CURL_URLS" || fail "no /sign call: $(cat "$STUB_CURL_URLS")"
    stage_privkey nocomment
    awk '{print $1, $2}' "$PUBKEY" >"$SANDBOX/nocomment.pub"
    run_cssh --sign-only --force --pubkey "$SANDBOX/nocomment.pub" host
    assert_ok
    stage_privkey nonl
    printf '%s' "$(cat "$PUBKEY")" >"$SANDBOX/nonl.pub"
    run_cssh --sign-only --force --pubkey "$SANDBOX/nonl.pub" host
    assert_ok
    grep -Fxq 'https://cerberus.test/sign' "$STUB_CURL_URLS" || fail "no /sign call: $(cat "$STUB_CURL_URLS")"
}

run_tests \
    test_pubkey_without_value \
    test_principals_without_value \
    test_url_without_value \
    test_cacert_without_value \
    test_option_with_value_still_parses \
    test_existing_key_directory_keeps_its_mode \
    test_current_directory_keeps_its_mode \
    test_created_key_directory_is_private \
    test_autogen_creates_ecdsa_p384_at_default_path \
    test_pubkey_flag_without_pub_suffix_is_refused \
    test_env_pubkey_without_pub_suffix_is_refused \
    test_pub_file_holding_a_private_key_is_refused \
    test_pub_file_with_two_lines_is_refused \
    test_pub_file_with_a_private_key_appended_is_refused \
    test_pub_file_that_is_not_a_key_line_is_refused \
    test_pub_path_that_is_a_directory_is_refused \
    test_normal_pub_file_still_signs
