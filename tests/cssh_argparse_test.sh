#!/usr/bin/env bash
# Tests for cssh's argument parsing and for what it does to the key directory.
#
#  * A value-taking option given with no value (`cssh --pubkey`) used to spin
#    forever: `shift 2` fails with one argument left, the arguments never shrink,
#    and the parse loop never ends. It must be a usage error (exit 2).
#  * When cssh generates a first key it chmods the key's directory to 700. It must
#    do that only for a directory it just created: a pre-existing /srv/shared or
#    `.` is not cssh's to tighten.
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

run_tests \
    test_pubkey_without_value \
    test_principals_without_value \
    test_url_without_value \
    test_cacert_without_value \
    test_option_with_value_still_parses \
    test_existing_key_directory_keeps_its_mode \
    test_current_directory_keeps_its_mode \
    test_created_key_directory_is_private \
    test_autogen_creates_ecdsa_p384_at_default_path
