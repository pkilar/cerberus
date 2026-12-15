#!/usr/bin/env bash
# Tests for cssh's optional terminal title (CSSH_TITLE).
#
# With CSSH_TITLE set, cssh names the terminal after the session it opens: it
# saves the title the terminal has, sets the expanded format, and restores the
# saved title when the session ends. What these tests guard:
#
#  * Escape sequences only where a terminal reads them. Never into a pipe or a
#    file, never on a dumb terminal, never from a --sign-only call (the renewal
#    bridge makes those while a session owns the terminal), and nothing at all
#    while CSSH_TITLE is unset.
#  * A title that tells the truth and carries nothing else. %r is the account the
#    session really opens, also after login-as-principal changed it, and no value
#    can put a control character into the title sequence.
#  * A typo must not cost a login. An unknown token is reported and the
#    connection goes ahead with the title left alone.
#
# The end-to-end tests need stdout to be a terminal, so they run cssh in a fresh
# shell under script(1) from util-linux, which gives it a pseudo-terminal.
#
#     bash tests/cssh_title_test.sh
#     zsh  tests/cssh_title_test.sh

# shellcheck disable=SC2329  # helpers are called from the test bodies run by run_tests
SUITE=cssh_title_test
# shellcheck source-path=SCRIPTDIR
. "$(dirname -- "$0")/cssh_testlib.sh"

ESC=$(printf '\033')
BEL=$(printf '\007')
PUSH="${ESC}[22;0t"
POP="${ESC}[23;0t"

# The child shell is the kind running this suite, so `zsh tests/...` tests zsh.
if [ -n "${ZSH_VERSION:-}" ]; then
    TITLE_SHELL=$(command -v zsh)
else
    TITLE_SHELL=$(command -v bash)
fi

if ! script -qec true /dev/null >/dev/null 2>&1 </dev/null; then
    printf '%s: needs script(1) from util-linux (script -qec CMD /dev/null)\n' "$SUITE" >&2
    exit 1
fi

# A cerberus-session already installed on this machine would stand in for the
# plain ssh call the fallback test is about.
INSTALLED_HELPER=$(command -v cerberus-session 2>/dev/null || true)

# title_setup is setup plus this suite's stubs.
#
# ssh answers `ssh -G` like the real one: host (the name as typed), user,
# hostname. The user is $STUB_SSH_G_USER unless the call carries `-o User=NAME`,
# which is how cssh applies a login name taken from the certificate. Set
# STUB_SSH_G_HOST to the empty string to leave the host line out, as an ssh that
# does not report it would. Any other call prints SSH-RAN and exits $STUB_SSH_RC.
#
# cerberus-session prints SESSION-RAN and exits $STUB_SESSION_RC.
title_setup() {
    setup
    cat >"$SANDBOX/bin/ssh" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >>"$STUB_SSH_LOG"
if [ "${1:-}" = "-G" ]; then
    user=${STUB_SSH_G_USER:-nobody}
    prev=""
    for a in "$@"; do
        case "$a" in
            User=*) [ "$prev" != "-o" ] || user=${a#User=} ;;
        esac
        prev=$a
    done
    if [ -n "${STUB_SSH_G_HOST-web01}" ]; then
        printf 'host %s\n' "${STUB_SSH_G_HOST-web01}"
    fi
    printf 'user %s\nhostname %s\nport 22\n' "$user" "${STUB_SSH_G_HOSTNAME:-web01.corp.example}"
    exit 0
fi
printf 'SSH-RAN\n'
exit "${STUB_SSH_RC:-0}"
STUB
    cat >"$SANDBOX/bin/cerberus-session" <<'STUB'
#!/bin/sh
printf 'SESSION-RAN\n'
exit "${STUB_SESSION_RC:-0}"
STUB
    chmod +x "$SANDBOX/bin/ssh" "$SANDBOX/bin/cerberus-session" \
        || fail "could not make the stubs executable"
    unset STUB_SSH_G_HOST STUB_SSH_G_HOSTNAME STUB_SSH_RC STUB_SESSION_RC CSSH_TITLE
    TERM=xterm-256color
    USER=localuser
    export TERM USER
}

# run_cssh_tty runs cssh with a pseudo-terminal on stdout and stderr, in a fresh
# shell. Everything that terminal was sent lands in $SANDBOX/tty. The arguments
# must be plain words: they are joined into one command line for script(1).
run_cssh_tty() {
    clear_logs
    cat >"$SANDBOX/run-cssh" <<EOF
#!$TITLE_SHELL
. "$CSSH_SH"
cssh "\$@"
EOF
    chmod +x "$SANDBOX/run-cssh" || fail "could not write the cssh runner"
    script -qec "$SANDBOX/run-cssh $*" /dev/null >"$SANDBOX/tty" 2>&1 </dev/null
    CSSH_RC=$?
    return 0
}

# tty_text prints what the terminal was sent, as one line.
tty_text() {
    LC_ALL=C tr -d '\r\n' <"$SANDBOX/tty"
}

assert_tty_has_no_escape() {
    if LC_ALL=C grep -q "$ESC" "$SANDBOX/tty"; then
        fail "the terminal was sent an escape sequence: $(LC_ALL=C cat -v "$SANDBOX/tty")"
    fi
    return 0
}

assert_tty_contains() {
    LC_ALL=C grep -aFq -- "$1" "$SANDBOX/tty" \
        || fail "the terminal was not sent '$1': $(LC_ALL=C cat -v "$SANDBOX/tty")"
}

# expand runs _cssh_title_expand and keeps its output and status.
expand() {
    TITLE_OUT=$(_cssh_title_expand "$@")
    TITLE_RC=$?
    return 0
}

assert_title() {
    [ "$TITLE_RC" -eq 0 ] || fail "_cssh_title_expand failed (rc $TITLE_RC), want '$1'"
    [ "$TITLE_OUT" = "$1" ] || fail "title is '$(printf '%s' "$TITLE_OUT" | LC_ALL=C cat -v)', want '$1'"
}

# ---------------------------------------------------------------------------
# The format
# ---------------------------------------------------------------------------

test_expand_prefix_login_and_typed_host() {
    expand 'crb: %r@%n' jsmith myhost.corp.example myhost localuser
    assert_title 'crb: jsmith@myhost'
}

test_expand_every_token() {
    expand '[%u] %r@%h (%n) 100%%' jsmith myhost.corp.example myhost localuser
    assert_title '[localuser] jsmith@myhost.corp.example (myhost) 100%'
}

test_expand_literal_text_only() {
    expand 'production: careful' jsmith myhost.corp.example myhost localuser
    assert_title 'production: careful'
}

test_expand_refuses_unknown_token() {
    for bad in '%x' 'crb: %r@%H' 'crb %' '%r%'; do
        expand "$bad" jsmith myhost.corp.example myhost localuser
        [ "$TITLE_RC" -ne 0 ] || fail "'$bad' was accepted as '$TITLE_OUT'"
        [ -z "$TITLE_OUT" ] || fail "'$bad' was refused but still printed '$TITLE_OUT'"
    done
}

# A value never ends the title sequence early or starts one of its own: escape
# sequences are removed whole, other control characters singly (BEL, CR, LF and
# the C1 control U+0085 here), in both the format and the values.
test_expand_strips_control_characters() {
    expand "a${ESC}]0;pwned${BEL}b %r %h" \
        "al${ESC}[2Jice" \
        "$(printf 'web\00701\r\nline2\302\205x')" \
        typed localuser
    assert_title 'ab alice web01line2x'
    [ "$(printf '%s' "$TITLE_OUT" | LC_ALL=C tr -d '\000-\037\177' | wc -c)" \
        -eq "$(printf '%s' "$TITLE_OUT" | wc -c)" ] \
        || fail "the title still holds a control character"
}

# ---------------------------------------------------------------------------
# On a terminal
# ---------------------------------------------------------------------------

test_title_saved_set_and_restored() {
    title_setup
    mint_cert "$SERVER_CERT" 701
    CSSH_TITLE='crb: %r@%n'
    export CSSH_TITLE
    run_cssh_tty web01
    assert_ok
    case "$(tty_text)" in
        *"${PUSH}${ESC}]0;crb: alice@web01${BEL}"*"SESSION-RAN"*"${POP}") ;;
        *) fail "want save, title, session, restore; the terminal was sent: $(LC_ALL=C cat -v "$SANDBOX/tty")" ;;
    esac
}

test_title_resolved_host_name() {
    title_setup
    mint_cert "$SERVER_CERT" 702
    CSSH_TITLE='%r@%h'
    export CSSH_TITLE
    run_cssh_tty web01
    assert_ok
    assert_tty_contains "${ESC}]0;alice@web01.corp.example${BEL}"
}

# An ssh that does not report the typed name still gets a host in %n.
test_title_typed_host_falls_back_to_host_name() {
    title_setup
    mint_cert "$SERVER_CERT" 703
    STUB_SSH_G_HOST=""
    export STUB_SSH_G_HOST
    CSSH_TITLE='%r@%n'
    export CSSH_TITLE
    run_cssh_tty web01
    assert_ok
    assert_tty_contains "${ESC}]0;alice@web01.corp.example${BEL}"
}

# login_as_issued: the certificate, not the command line, names the account.
test_title_names_the_account_the_certificate_sets() {
    title_setup
    cp "$PUBKEY" "$SANDBOX/mint.pub" || fail "could not stage a key to sign"
    "$REAL_SSH_KEYGEN" -q -s "$SANDBOX/ca" -I cssh-test -n jsmith -z 704 -V +1h \
        -O extension:login-as-principal@cerberus "$SANDBOX/mint.pub" \
        || fail "ssh-keygen could not mint a certificate"
    mv "$SANDBOX/mint-cert.pub" "$SERVER_CERT" || fail "could not place the minted cert"
    STUB_SSH_G_USER=root-ro
    export STUB_SSH_G_USER
    CSSH_TITLE='crb: %r@%n'
    export CSSH_TITLE
    run_cssh_tty root-ro@web01
    assert_ok
    assert_tty_contains "${ESC}]0;crb: jsmith@web01${BEL}"
}

test_title_keeps_the_session_exit_status() {
    title_setup
    mint_cert "$SERVER_CERT" 705
    STUB_SESSION_RC=7
    export STUB_SESSION_RC
    CSSH_TITLE='crb: %r@%n'
    export CSSH_TITLE
    run_cssh_tty web01
    assert_rc 7
    case "$(tty_text)" in
        *"SESSION-RAN"*"${POP}") ;;
        *) fail "the title was not restored after a failed session: $(LC_ALL=C cat -v "$SANDBOX/tty")" ;;
    esac
}

test_title_on_the_plain_ssh_path() {
    if [ -n "$INSTALLED_HELPER" ]; then
        printf '      skipped: cerberus-session is installed at %s\n' "$INSTALLED_HELPER" >&2
        return 0
    fi
    title_setup
    rm -f "$SANDBOX/bin/cerberus-session"
    mint_cert "$SERVER_CERT" 706
    STUB_SSH_RC=3
    export STUB_SSH_RC
    CSSH_TITLE='crb: %r@%n'
    export CSSH_TITLE
    run_cssh_tty web01
    assert_rc 3
    case "$(tty_text)" in
        *"${PUSH}${ESC}]0;crb: alice@web01${BEL}"*"SSH-RAN"*"${POP}") ;;
        *) fail "want save, title, ssh, restore; the terminal was sent: $(LC_ALL=C cat -v "$SANDBOX/tty")" ;;
    esac
}

# ---------------------------------------------------------------------------
# Where no escape sequence may go
# ---------------------------------------------------------------------------

test_no_title_unless_asked() {
    title_setup
    mint_cert "$SERVER_CERT" 710
    run_cssh_tty web01
    assert_ok
    assert_tty_contains "SESSION-RAN"
    assert_tty_has_no_escape
}

test_no_title_when_stdout_is_not_a_terminal() {
    title_setup
    mint_cert "$SERVER_CERT" 711
    CSSH_TITLE='crb: %r@%n'
    export CSSH_TITLE
    run_cssh web01
    assert_ok
    grep -Fxq 'SESSION-RAN' "$SANDBOX/out" || fail "the session did not run: $(cat "$SANDBOX/out")"
    if LC_ALL=C grep -q "$ESC" "$SANDBOX/out" "$SANDBOX/err"; then
        fail "an escape sequence was written to a file: $(LC_ALL=C cat -v "$SANDBOX/out" "$SANDBOX/err")"
    fi
}

test_no_title_on_a_terminal_without_one() {
    title_setup
    mint_cert "$SERVER_CERT" 712
    CSSH_TITLE='crb: %r@%n'
    export CSSH_TITLE
    for term in dumb linux; do
        TERM=$term
        export TERM
        run_cssh_tty web01
        assert_ok
        assert_tty_contains "SESSION-RAN"
        assert_tty_has_no_escape
    done
}

# The renewal bridge calls `cssh --sign-only` while a session owns the terminal.
test_no_title_from_sign_only() {
    title_setup
    mint_cert "$SERVER_CERT" 713
    CSSH_TITLE='crb: %r@%n'
    export CSSH_TITLE
    run_cssh_tty --sign-only --force web01
    assert_ok
    assert_tty_has_no_escape
}

test_unknown_token_is_reported_and_the_session_still_opens() {
    title_setup
    mint_cert "$SERVER_CERT" 714
    CSSH_TITLE='crb: %r@%H'
    export CSSH_TITLE
    run_cssh_tty web01
    assert_ok
    assert_tty_contains "cssh: CSSH_TITLE"
    assert_tty_contains "SESSION-RAN"
    assert_tty_has_no_escape
}

run_tests \
    test_expand_prefix_login_and_typed_host \
    test_expand_every_token \
    test_expand_literal_text_only \
    test_expand_refuses_unknown_token \
    test_expand_strips_control_characters \
    test_title_saved_set_and_restored \
    test_title_resolved_host_name \
    test_title_typed_host_falls_back_to_host_name \
    test_title_names_the_account_the_certificate_sets \
    test_title_keeps_the_session_exit_status \
    test_title_on_the_plain_ssh_path \
    test_no_title_unless_asked \
    test_no_title_when_stdout_is_not_a_terminal \
    test_no_title_on_a_terminal_without_one \
    test_no_title_from_sign_only \
    test_unknown_token_is_reported_and_the_session_still_opens
