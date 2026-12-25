# cssh — Cerberus-signed SSH wrapper (system-wide, bash + zsh).
#
# Fetches a short-lived OpenSSH user certificate from the Cerberus signing API
# and drops it next to the matching private key as <key>-cert.pub, where ssh(1)
# auto-loads it. Caches the cert and re-signs only when it is missing,
# unreadable, or about to expire. If the user has no SSH key yet, cssh generates
# an ECDSA P-384 keypair first (opt out: CSSH_AUTOGEN=0).
#
# Authenticates to the API with Kerberos/SPNEGO by default. Set CSSH_AUTH=oidc
# (or pass --oauth) to authenticate with an OIDC identity provider instead, via
# the OAuth 2.0 Device Authorization Grant (RFC 8628): cssh prints a URL + code
# to visit in a browser, then caches the resulting bearer token (with silent
# refresh) so subsequent calls don't re-prompt. See "OIDC authentication" below.
#
# ── Install ──────────────────────────────────────────────────────────────────
#   sudo install -m 0644 cssh.sh /etc/profile.d/cssh.sh
#
# ── Loading (login vs interactive) ───────────────────────────────────────────
# /etc/profile.d/*.sh runs for LOGIN shells only. This file only DEFINES the
# cssh function and runs nothing at load time, so it is safe to source from any
# POSIX shell (bash, zsh, dash/sh).
#
#   bash — login shells source /etc/profile, which sources /etc/profile.d/*.sh.
#          To also cover non-login interactive bash (e.g. new terminal tabs),
#          source it from /etc/bashrc (RHEL/Fedora/Amazon Linux) or
#          /etc/bash.bashrc (Debian/Ubuntu):
#              [ -r /etc/profile.d/cssh.sh ] && . /etc/profile.d/cssh.sh
#
#   zsh  — reads /etc/profile.d/*.sh ONLY if the system's zsh startup sources
#          /etc/profile. Debian/Ubuntu/Arch do this via /etc/zprofile
#          (`emulate sh -c 'source /etc/profile'`). On RHEL/Fedora/Amazon Linux,
#          add one line to /etc/zshrc (or /etc/zsh/zshrc):
#              [ -r /etc/profile.d/cssh.sh ] && . /etc/profile.d/cssh.sh
#
# ── Site configuration ───────────────────────────────────────────────────────
# This file is plain code and is REPLACED on package upgrade — do NOT edit it for
# site config. Set your Cerberus endpoint for all users in the companion file
# /etc/profile.d/cerberus-env.sh (shipped %config(noreplace), so edits survive
# upgrades), or export the variables from your own environment / config
# management:
#   export CERBERUS_URL=https://cerberus.example.com:8443
#   export CERBERUS_CACERT=/etc/pki/ca-trust/source/anchors/cerberus-ca.pem
# Users may still override per-shell (export CERBERUS_URL) or per-call (--url).
# With CERBERUS_URL unset, cssh errors clearly rather than guessing an endpoint.
#
# ── Environment variables ────────────────────────────────────────────────────
#   CERBERUS_URL          Base URL of the signing API (required; must be https://;
#                         /sign appended).
#   CERBERUS_CACERT       CA bundle to trust for the API's TLS cert (optional;
#                         defaults to the system trust store).
#   CSSH_PUBKEY           Public key to sign (default ~/.ssh/id_ecdsa.pub).
#   CSSH_REFRESH_BEFORE   Re-sign if the cert expires within N seconds (default 300).
#   CSSH_PRINCIPALS       Comma-separated principals to request. If unset, cssh
#                         asks `ssh -G` for the login user of the destination
#                         (covers user@host, -l user, and ssh_config User).
#   CSSH_AUTOGEN          Auto-generate a passphraseless ECDSA P-384 keypair when the
#                         key is missing (default on). Set to 0/false/no/off to
#                         disable and error instead.
#   CSSH_AUTH             Authentication method: "kerberos" (default) or "oidc".
#                         --oauth forces "oidc" for a single call.
#   CSSH_TITLE            Terminal title for the session, e.g. 'crb: %r@%n'
#                         (optional; unset or empty leaves the title alone).
#                         Literal text plus tokens, lettered as in ssh_config(5):
#                         %r login name on the remote host, %h remote host name
#                         (after ssh_config HostName), %n host as typed, %u local
#                         user name, %% a percent sign. Set only when stdout is a
#                         terminal; the previous title is restored afterwards.
#
# ── OIDC authentication (CSSH_AUTH=oidc / --oauth) ───────────────────────────
# For users without Kerberos, cssh can authenticate to the API with an OIDC
# bearer token obtained via the OAuth 2.0 Device Authorization Grant: it prints a
# verification URL + user code, you approve in a browser, and cssh polls for the
# token. The token (and its refresh token, when the IdP grants offline_access) is
# cached at ${XDG_CACHE_HOME:-~/.cache}/cerberus/oidc-token.json (mode 0600) and
# renewed silently, so you approve once and then ssh/scp/rsync for as long as the
# refresh token lives. Requires jq and curl (already cssh dependencies).
#
#   CSSH_OIDC_ISSUER      OIDC issuer URL (required for OIDC; discovery base; must
#                         be https://, as must the endpoints discovery returns).
#   CSSH_OIDC_CLIENT_ID   OAuth public client ID registered for the device flow.
#   CSSH_OIDC_SCOPE       Scopes to request. Default
#                         "openid profile email groups offline_access"
#                         (offline_access is what enables silent refresh).
#   CSSH_OIDC_AUDIENCE    Requested token audience — set this if your IdP needs it
#                         to mint an access token carrying the Cerberus API's aud
#                         (e.g. Auth0). Optional.
#   CSSH_OIDC_TOKEN       Which token to send: "access" (default) or "id".
#   CSSH_OIDC_CACERT      CA bundle to trust for the IdP's TLS (optional).
#   CSSH_OIDC_CLIENT_SECRET  Client secret, if the IdP requires one (optional).
#   CSSH_OIDC_OPEN        Try to open the verification URL in a browser
#                         (xdg-open/open); default off (the URL is always printed).
#
# ── Per-call flags (consumed before the rest is passed to ssh) ───────────────
#   --extend              renew the current remote session; accepts no arguments.
#   --principals u1,u2    override CSSH_PRINCIPALS for this call
#   --pubkey PATH         override CSSH_PUBKEY for this call
#   --url URL             override CERBERUS_URL for this call
#   --cacert PATH         override CERBERUS_CACERT for this call
#   --force               re-sign even if the cached cert is still valid
#   --sign-only           fetch/refresh the cert and exit WITHOUT running ssh
#                         (pre-authenticate, then use scp/rsync/sftp/git/etc.).
#                         Silent by default; add --verbose to print the cert
#                         path. HOST is optional and, if given, is used only to
#                         resolve the principal.
#   --all-principals      request a cert for EVERY principal in your first
#                         Cerberus group (the server expands the group's finite
#                         allowed_principals). Requires --sign-only and is
#                         mutually exclusive with --principals. Refused server-
#                         side if that group grants "*" (unbounded).
#   --self                fetch a cert for your OWN identity (the server issues
#                         for the short uid of your Kerberos principal) and exit.
#                         Requires --sign-only, and the server's self_principal
#                         to be enabled for your realm. Mutually exclusive with
#                         --principals and --all-principals. To just connect as
#                         yourself, run cssh normally — the server accepts a
#                         request for your own uid without any flag.
#   --oauth               authenticate with OIDC (device flow) for this call
#                         instead of Kerberos (same as CSSH_AUTH=oidc). Requires
#                         CSSH_OIDC_ISSUER and CSSH_OIDC_CLIENT_ID.
#   --verbose             print the cert path to stdout in --sign-only mode
#                         (otherwise --sign-only is silent).
#   --                    end of cssh flags; remaining args go to ssh verbatim

# ── OIDC device-flow helpers (file-level on purpose) ─────────────────────────
# Unlike the small nested helpers inside cssh() (which are unset on return to
# keep the shell namespace clean), the OIDC device-flow logic is large enough
# that carrying it as two _cssh_-prefixed module functions — defined once when
# this file is sourced — is clearer and avoids per-call define/unset bookkeeping.
# They are only invoked when the caller opts into OIDC (CSSH_AUTH=oidc / --oauth)
# AND a fresh certificate is actually needed.

# _cssh_require_https refuses any URL that is not https://. cssh sends bearer
# tokens, client secrets and Kerberos negotiation to the URLs it is configured
# with and to the endpoints an IdP's discovery document names, so a plain-http
# (or scheme-less, or file://) URL must never get that far. No opt-out.
#   $1 = what the URL is (for the message)   $2 = the URL
# Prints an error and returns 1 when the scheme is anything else.
_cssh_require_https() {
    case "$2" in
        [Hh][Tt][Tt][Pp][Ss]://?*) return 0 ;;
    esac
    printf 'cssh: %s must be an https:// URL (got "%s")\n' "$1" "$(printf '%s' "$2" | _cssh_clean_line)" >&2
    return 1
}

# _cssh_clean filters stdin so text from the server or the IdP can be printed to
# a terminal: ANSI CSI and OSC escape sequences are removed whole (in their ESC
# form and in the single-character C1 form below), then every remaining C0
# control character (including a bare ESC, BEL and CR) except newline and tab,
# and DEL. The C1 controls (U+0080-U+009F) get the same treatment in their UTF-8
# form, the byte pairs C2 80 .. C2 9F: some terminals act on C2 9B (CSI) and
# C2 9D (OSC) as they do on ESC [ and ESC ]. Only that exact pair is matched, so
# other UTF-8 text (which never has C2 followed by 80-9F except as a C1 control)
# passes byte for byte. Without it an error body or a verification URL could
# carry sequences that rewrite the screen, set the title or fake a prompt.
#
# Removing bytes can bring two others together, so the order matters: the C0 and
# DEL bytes (and, in _cssh_clean_line, the newlines) go first, and the bare C1
# pairs are removed last, repeatedly until none is left, so that C2 <C0> 9B or
# C2 C2 9B 9B cannot turn into a pair after it was looked for.
#   $1 = "line" to drop the newlines as well (see _cssh_clean_line)
_cssh_clean_filter() {
    local _esc _bel _c1 _lo _hi _csi _osc _st _drop
    _esc=$(printf '\033')
    _bel=$(printf '\007')
    _c1=$(printf '\302')
    _lo=$(printf '\200')
    _hi=$(printf '\237')
    _csi=$(printf '\302\233')
    _osc=$(printf '\302\235')
    _st=$(printf '\302\234')
    _drop='\000-\010\013-\037\177'
    [ "${1:-}" != line ] || _drop='\000-\010\012-\037\177'
    LC_ALL=C sed \
        -e "s#${_esc}\\[[0-9;:<=>?]*[ -/]*[@-~]##g" \
        -e "s#${_esc}\\][^${_bel}]*${_bel}##g" \
        -e "s#${_esc}\\][^${_esc}]*${_esc}\\\\##g" \
        -e "s#${_csi}[0-9;:<=>?]*[ -/]*[@-~]##g" \
        -e "s#${_osc}[^${_bel}]*${_bel}##g" \
        -e "s#${_osc}[^${_c1}]*${_st}##g" \
        | LC_ALL=C tr -d "$_drop" \
        | LC_ALL=C sed \
            -e ':a' \
            -e "s#${_c1}[${_lo}-${_hi}]##g" \
            -e 'ta'
}

_cssh_clean() {
    _cssh_clean_filter
}

# _cssh_clean_line is _cssh_clean for a value that belongs on one line (a URL, a
# user code): newlines go too, so it cannot start a fake line of its own. They
# are dropped inside the filter, before the C1 pass, not after it.
_cssh_clean_line() {
    _cssh_clean_filter line
}

# Every curl call in this file starts with -q, which curl honours only as its
# first argument: no curlrc is read, so none can switch off certificate
# checking, follow redirects or set a proxy for a call that carries credentials.

# _cssh_curl_cfg prints one line of curl config-file syntax, `OPTION = "VALUE"`,
# for feeding to `curl -K -` on a pipe. This is how cssh gives curl anything
# secret (bearer tokens, refresh tokens, client secrets, device codes): a
# credential on curl's command line is readable by every local user in
# /proc/<pid>/cmdline while curl runs, whereas a pipe fed by the shell's own
# printf builtin never appears in any argv. Do not replace the pipe with a temp
# file; secrets must not touch disk here.
#   $1 = curl option name without dashes (header, data-urlencode)   $2 = value
# Inside the double quotes curl treats backslash as an escape, so backslash and
# double quote are escaped. A control character (above all a line break) is
# refused rather than escaped: it could end the value early and smuggle further
# options into the config. Returns 1, printing nothing, for such a value.
_cssh_curl_cfg() {
    local _opt="$1" _val="$2"
    case "$_val" in
        *[[:cntrl:]]*) return 1 ;;
    esac
    printf '%s = "%s"\n' "$_opt" "$(printf '%s' "$_val" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')"
}

# _cssh_pubkey_file_ok succeeds only for a file that is safe to upload as the
# public key to sign: a regular, readable file whose whole content is one
# `<type> <base64> [comment]` line (one optional trailing newline), with no
# control character and no "PRIVATE KEY" anywhere in it. cssh uploads this file
# verbatim, so `--pubkey ~/.ssh/id_ecdsa` (the private half) or a .pub file that
# was overwritten with one must be stopped here, before anything is sent.
#   $1 = path
_cssh_pubkey_file_ok() {
    local _f="$1" _size _plain _line _type _rest _blob _comment
    [ -f "$_f" ] && [ -r "$_f" ] || return 1
    _size=$(LC_ALL=C wc -c < "$_f" | tr -d ' ')
    case "$_size" in ''|*[!0-9]*) return 1 ;; esac
    [ "$_size" -gt 0 ] && [ "$_size" -le 16384 ] || return 1
    # A NUL would hide the rest of the file from the line checks below.
    _plain=$(LC_ALL=C tr -d '\000' < "$_f" | wc -c | tr -d ' ')
    [ "$_plain" = "$_size" ] || return 1
    if LC_ALL=C grep -aqF 'PRIVATE KEY' "$_f"; then return 1; fi
    [ "$(LC_ALL=C awk 'END{print NR}' "$_f")" = 1 ] || return 1
    _line=$(LC_ALL=C awk 'NR==1{print; exit}' "$_f")
    case "$_line" in *' '*) ;; *) return 1 ;; esac
    _type=${_line%% *}
    _rest=${_line#* }
    _blob=${_rest%% *}
    _comment=
    case "$_rest" in *' '*) _comment=${_rest#* } ;; esac
    [ -n "$_type" ] && [ -n "$_blob" ] || return 1
    case "$_type" in *[!A-Za-z0-9@._-]*) return 1 ;; esac
    case "$_blob" in *[!A-Za-z0-9+/=]*) return 1 ;; esac
    case "$_comment" in *[[:cntrl:]]*) return 1 ;; esac
    return 0
}

# _cssh_login_name_ok succeeds when $1 is usable as an ssh login name taken from
# a certificate: 1 to 255 characters from [A-Za-z0-9_.@-], not starting with
# . @ or - (so it can never be read as an ssh option). The character lists are
# spelled out rather than written as ranges so the result does not depend on the
# locale's collation order, in bash or zsh.
_cssh_login_name_ok() {
    case "$1" in
        ''|[!abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_]*) return 1 ;;
        *[!abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.@-]*) return 1 ;;
    esac
    [ "${#1}" -le 255 ]
}

# _cssh_clamp_int prints a non-negative integer bounded to [min, max]: the value
# itself when it is all digits, else the default. Leading zeros are dropped (so
# later arithmetic never reads them as octal) and an absurdly long digit string
# counts as the maximum rather than overflowing.
#   $1 = value   $2 = default   $3 = min   $4 = max
_cssh_clamp_int() {
    local _v="$1" _def="$2" _min="$3" _max="$4"
    case "$_v" in ''|*[!0-9]*) _v=$_def ;; esac
    while [ "${#_v}" -gt 1 ] && [ "${_v#0}" != "$_v" ]; do _v=${_v#0}; done
    [ "${#_v}" -le 9 ] || _v=$_max
    [ "$_v" -ge "$_min" ] || _v=$_min
    [ "$_v" -le "$_max" ] || _v=$_max
    printf '%s' "$_v"
}

# _cssh_title_expand prints the terminal title for a session: the CSSH_TITLE
# format with its tokens replaced. The letters are the ones ssh_config(5) uses:
#   %r  login name on the remote host     %h  remote host name
#   %n  host as typed on the command line %u  local user name     %%  a percent
# Anything else is literal text. An unknown token or a % at the very end makes
# it return 1 and print nothing, so a typo is reported instead of shown.
#   $1 = format   $2 = %r   $3 = %h   $4 = %n   $5 = %u
# The result goes into a title escape sequence, so it passes through
# _cssh_clean_line: no value (a HostName from ssh_config, a principal from a
# certificate) can end that sequence early or start another one.
_cssh_title_expand() {
    local _fmt="$1" _out="" _lit
    while [ -n "$_fmt" ]; do
        case "$_fmt" in
            %r*) _out="$_out$2"; _fmt=${_fmt#??} ;;
            %h*) _out="$_out$3"; _fmt=${_fmt#??} ;;
            %n*) _out="$_out$4"; _fmt=${_fmt#??} ;;
            %u*) _out="$_out$5"; _fmt=${_fmt#??} ;;
            %%*) _out="$_out%"; _fmt=${_fmt#??} ;;
            %*)  return 1 ;;
            *)
                # Literal text up to the next %, or to the end.
                _lit=${_fmt%%%*}
                _out="$_out$_lit"
                _fmt=${_fmt#"$_lit"}
                ;;
        esac
    done
    printf '%s' "$_out" | _cssh_clean_line
}

# _cssh_oidc_store persists an OAuth token-endpoint response to the on-disk cache
# (mode 0600) and prints the token to send (per CSSH_OIDC_TOKEN) to stdout.
#   $1 = path to the token-endpoint JSON response
#   $2 = fallback refresh_token to keep when the response omits a new one
# Returns 1 if the requested token type is absent from the response. A cache
# write failure is non-fatal — the token is still returned so signing proceeds.
_cssh_oidc_store() {
    local _resp="$1" _fallback_refresh="$2"
    local _issuer="$CSSH_OIDC_ISSUER" _cid="$CSSH_OIDC_CLIENT_ID"
    local _scope="${CSSH_OIDC_SCOPE:-openid profile email groups offline_access}"
    local _aud="${CSSH_OIDC_AUDIENCE:-}"
    local _want="${CSSH_OIDC_TOKEN:-access}"
    local _dir="${XDG_CACHE_HOME:-$HOME/.cache}/cerberus"
    local _file="$_dir/oidc-token.json"

    local _at _it _exp_in _now _expiry _send
    _at=$(jq -r '.access_token // empty' "$_resp" 2>/dev/null)
    _it=$(jq -r '.id_token // empty' "$_resp" 2>/dev/null)
    _exp_in=$(jq -r '.expires_in // empty' "$_resp" 2>/dev/null)
    case "$_exp_in" in ''|*[!0-9]*) _exp_in=300 ;; esac
    _now=$(date +%s); _expiry=$((_now + _exp_in))

    if [ "$_want" = id ]; then _send="$_it"; else _send="$_at"; fi
    if [ -z "$_send" ]; then
        printf 'cssh: OIDC token response has no %s token\n' "$_want" >&2
        return 1
    fi

    # Cache both tokens + refresh token so a later CSSH_OIDC_TOKEN change reuses
    # the same response. Expiry tracks the access token's expires_in; a stale
    # token is caught by the sign path's one-shot 401 retry regardless.
    [ -d "$_dir" ] || { mkdir -p "$_dir" 2>/dev/null && chmod 700 "$_dir" 2>/dev/null; }
    local _tmp
    if _tmp=$(mktemp "${_file}.XXXXXX" 2>/dev/null); then
        # The tokens are read from the response file and the fallback refresh
        # token comes through the environment, never as --arg: jq's argv is
        # world-readable in /proc/<pid>/cmdline, its environment is not.
        if _CSSH_FALLBACK_RT="$_fallback_refresh" jq -c \
            --arg iss "$_issuer" --arg cid "$_cid" --arg aud "$_aud" --arg scope "$_scope" \
            --argjson exp "$_expiry" \
            '(.refresh_token // "") as $r
             | {issuer:$iss, client_id:$cid, audience:$aud, scope:$scope,
                access_token:(.access_token // ""), id_token:(.id_token // ""),
                refresh_token:(if $r != "" then $r else ($ENV._CSSH_FALLBACK_RT // "") end),
                expiry:$exp}' "$_resp" \
            >| "$_tmp" 2>/dev/null
        then
            chmod 600 "$_tmp" 2>/dev/null
            mv -f "$_tmp" "$_file" 2>/dev/null || rm -f "$_tmp"
        else
            rm -f "$_tmp"
        fi
    fi
    printf '%s' "$_send"
    return 0
}

# _cssh_oidc_token obtains an OIDC bearer token for the Cerberus API via the
# OAuth 2.0 Device Authorization Grant (RFC 8628), with a cached-token fast path
# and silent refresh-token renewal. It prints the token to stdout; every prompt
# and diagnostic goes to stderr, so `tok=$(_cssh_oidc_token)` captures only the
# token. Requires CSSH_OIDC_ISSUER and CSSH_OIDC_CLIENT_ID.
#   $1 = force (1 = skip the cached access token; renew via refresh_token, else
#        run the device flow). Used by the sign path's 401 retry.
#   $2 = non-interactive: 0 = may prompt. 1 = return the cached, unexpired token
#        or fail; never refresh, never start the device flow (the cache-check
#        policy probe). 2 = no device flow: a silent refresh is allowed, but if
#        that is not enough, fail instead of prompting (the renewal bridge, which
#        runs unattended while a remote session is open).
_cssh_oidc_token() {
    local _force="${1:-0}" _noninteractive="${2:-0}"
    local _issuer="${CSSH_OIDC_ISSUER:-}" _cid="${CSSH_OIDC_CLIENT_ID:-}"
    local _scope="${CSSH_OIDC_SCOPE:-openid profile email groups offline_access}"
    local _aud="${CSSH_OIDC_AUDIENCE:-}"
    local _secret="${CSSH_OIDC_CLIENT_SECRET:-}"
    local _want="${CSSH_OIDC_TOKEN:-access}"
    local _cacert="${CSSH_OIDC_CACERT:-}"
    local _skew="${CSSH_OIDC_SKEW:-30}"
    case "$_skew" in ''|*[!0-9]*) _skew=30 ;; esac

    if [ -z "$_issuer" ] || [ -z "$_cid" ]; then
        printf 'cssh: OIDC auth needs CSSH_OIDC_ISSUER and CSSH_OIDC_CLIENT_ID (set them in /etc/profile.d/cerberus-env.sh)\n' >&2
        return 1
    fi
    _cssh_require_https CSSH_OIDC_ISSUER "$_issuer" || return 1

    local _dir="${XDG_CACHE_HOME:-$HOME/.cache}/cerberus"
    local _file="$_dir/oidc-token.json"
    local _now _tmp _code _cached_refresh="" _match=0
    # Declared once, up here: zsh prints the value of a variable that is re-declared
    # with a bare `local` inside a loop, which would land on this function's stdout
    # (the token) on every poll after the first.
    local _cfg _dcfg _pcfg _err
    _now=$(date +%s)

    # Cache is reusable only when issuer/client/audience/scope all still match.
    if [ -r "$_file" ]; then
        local _m
        _m=$(jq -r --arg iss "$_issuer" --arg cid "$_cid" --arg aud "$_aud" --arg scope "$_scope" \
            'if (.issuer==$iss and .client_id==$cid and (.audience//"")==$aud and (.scope//"")==$scope) then "1" else "0" end' \
            "$_file" 2>/dev/null)
        [ "$_m" = 1 ] && _match=1
    fi

    # 1) Fast path: a still-valid cached token (unless the caller forced renewal).
    if [ "$_force" -eq 0 ] && [ "$_match" -eq 1 ]; then
        local _exp _send
        _exp=$(jq -r '.expiry // 0' "$_file" 2>/dev/null)
        case "$_exp" in ''|*[!0-9]*) _exp=0 ;; esac
        if [ "$_exp" -gt $((_now + _skew)) ]; then
            if [ "$_want" = id ]; then _send=$(jq -r '.id_token // empty' "$_file" 2>/dev/null)
            else _send=$(jq -r '.access_token // empty' "$_file" 2>/dev/null); fi
            if [ -n "$_send" ]; then printf '%s' "$_send"; return 0; fi
        fi
    fi
    # A non-interactive caller wants only what the cache already holds.
    if [ "$_noninteractive" -eq 1 ]; then
        return 1
    fi
    [ "$_match" -eq 1 ] && _cached_refresh=$(jq -r '.refresh_token // empty' "$_file" 2>/dev/null)
    if [ "$_noninteractive" -eq 2 ] && [ -z "$_cached_refresh" ]; then
        printf 'cssh: OIDC sign-in is needed but this is a non-interactive renewal; run cssh --oauth in a terminal\n' >&2
        return 1
    fi

    # OIDC discovery — locate the device-authorization and token endpoints.
    _tmp=$(mktemp "${TMPDIR:-/tmp}/cssh-oidc.XXXXXX") || return 1
    _code=$(
        set -- -q --silent --show-error --connect-timeout 10 --max-time 30 --proto '=https' --proto-redir '=https' -o "$_tmp" -w '%{http_code}'
        [ -n "$_cacert" ] && set -- "$@" --cacert "$_cacert"
        curl "$@" "${_issuer%/}/.well-known/openid-configuration"
    )
    if [ "$_code" != 200 ]; then
        printf 'cssh: OIDC discovery failed (HTTP %s) at %s/.well-known/openid-configuration\n' "$_code" "${_issuer%/}" >&2
        rm -f "$_tmp"; return 1
    fi
    local _dev_ep _tok_ep
    _dev_ep=$(jq -r '.device_authorization_endpoint // empty' "$_tmp" 2>/dev/null)
    _tok_ep=$(jq -r '.token_endpoint // empty' "$_tmp" 2>/dev/null)
    if [ -z "$_dev_ep" ] || [ -z "$_tok_ep" ]; then
        printf 'cssh: issuer advertises no device_authorization_endpoint (device flow unsupported)\n' >&2
        rm -f "$_tmp"; return 1
    fi
    # The discovery document is the IdP's to write, and these endpoints receive
    # the refresh token, client secret and device code.
    if ! _cssh_require_https "OIDC device_authorization_endpoint" "$_dev_ep" \
        || ! _cssh_require_https "OIDC token_endpoint" "$_tok_ep"; then
        rm -f "$_tmp"; return 1
    fi

    # 2) Silent refresh, when we hold a cached refresh token.
    if [ -n "$_cached_refresh" ]; then
        printf 'cssh: refreshing OIDC token...\n' >&2
        # The request body travels as a curl config on stdin (see _cssh_curl_cfg).
        _cfg=$(
            _cssh_curl_cfg data-urlencode "grant_type=refresh_token" || exit 1
            _cssh_curl_cfg data-urlencode "client_id=$_cid" || exit 1
            _cssh_curl_cfg data-urlencode "refresh_token=$_cached_refresh" || exit 1
            _cssh_curl_cfg data-urlencode "scope=$_scope" || exit 1
            if [ -n "$_aud" ]; then _cssh_curl_cfg data-urlencode "audience=$_aud" || exit 1; fi
            if [ -n "$_secret" ]; then _cssh_curl_cfg data-urlencode "client_secret=$_secret" || exit 1; fi
        ) || { printf 'cssh: OIDC refresh request holds a control character; refusing to send it\n' >&2; rm -f "$_tmp"; return 1; }
        _code=$(
            set -- -q --silent --show-error --connect-timeout 10 --max-time 30 --proto '=https' --proto-redir '=https' -o "$_tmp" -w '%{http_code}' -K -
            [ -n "$_cacert" ] && set -- "$@" --cacert "$_cacert"
            printf '%s\n' "$_cfg" | curl "$@" "$_tok_ep"
        )
        if [ "$_code" = 200 ]; then
            local _out; _out=$(_cssh_oidc_store "$_tmp" "$_cached_refresh"); local _rc=$?
            rm -f "$_tmp"
            [ "$_rc" -eq 0 ] && [ -n "$_out" ] && { printf '%s' "$_out"; return 0; }
            return 1
        fi
        printf 'cssh: OIDC refresh failed (HTTP %s); falling back to device login\n' "$_code" >&2
    fi

    if [ "$_noninteractive" -eq 2 ]; then
        printf 'cssh: OIDC refresh failed and a non-interactive renewal cannot start a device login; run cssh --oauth in a terminal\n' >&2
        rm -f "$_tmp"; return 1
    fi

    # 3) Device Authorization Grant.
    _dcfg=$(
        _cssh_curl_cfg data-urlencode "client_id=$_cid" || exit 1
        _cssh_curl_cfg data-urlencode "scope=$_scope" || exit 1
        if [ -n "$_aud" ]; then _cssh_curl_cfg data-urlencode "audience=$_aud" || exit 1; fi
        if [ -n "$_secret" ]; then _cssh_curl_cfg data-urlencode "client_secret=$_secret" || exit 1; fi
    ) || { printf 'cssh: device authorization request holds a control character; refusing to send it\n' >&2; rm -f "$_tmp"; return 1; }
    _code=$(
        set -- -q --silent --show-error --connect-timeout 10 --max-time 30 --proto '=https' --proto-redir '=https' -o "$_tmp" -w '%{http_code}' -K -
        [ -n "$_cacert" ] && set -- "$@" --cacert "$_cacert"
        printf '%s\n' "$_dcfg" | curl "$@" "$_dev_ep"
    )
    if [ "$_code" != 200 ]; then
        local _e; _e=$(jq -r '.error_description // .error // empty' "$_tmp" 2>/dev/null | _cssh_clean_line)
        printf 'cssh: device authorization request failed (HTTP %s): %s\n' "$_code" "${_e:-unknown}" >&2
        rm -f "$_tmp"; return 1
    fi
    local _device_code _user_code _vuri _vuri_complete _interval _expires
    _device_code=$(jq -r '.device_code // empty' "$_tmp" 2>/dev/null)
    # What is shown to the user comes from the IdP; strip terminal control
    # sequences before it reaches the screen.
    _user_code=$(jq -r '.user_code // empty' "$_tmp" 2>/dev/null | _cssh_clean_line)
    _vuri=$(jq -r '.verification_uri // .verification_url // empty' "$_tmp" 2>/dev/null | _cssh_clean_line)
    _vuri_complete=$(jq -r '.verification_uri_complete // empty' "$_tmp" 2>/dev/null | _cssh_clean_line)
    _interval=$(jq -r '.interval // 5' "$_tmp" 2>/dev/null)
    _expires=$(jq -r '.expires_in // 600' "$_tmp" 2>/dev/null)
    # Both numbers are the IdP's to choose: bound them so it cannot make cssh poll
    # in a tight loop, wait for hours, or overflow the arithmetic below.
    _interval=$(_cssh_clamp_int "$_interval" 5 1 30)
    _expires=$(_cssh_clamp_int "$_expires" 300 1 1800)
    if [ -z "$_device_code" ] || [ -z "$_user_code" ] || [ -z "$_vuri" ]; then
        printf 'cssh: incomplete device authorization response\n' >&2
        rm -f "$_tmp"; return 1
    fi

    printf '\ncssh: to authenticate, open this URL in a browser:\n\n    %s\n\nand enter the code:  %s\n\n' "$_vuri" "$_user_code" >&2
    [ -n "$_vuri_complete" ] && printf 'cssh: (or open this direct link, code pre-filled)\n\n    %s\n\n' "$_vuri_complete" >&2
    case "${CSSH_OIDC_OPEN:-0}" in
        1|true|yes|on|TRUE|YES|ON)
            # Hand the browser opener only an https URL: the IdP chose this one.
            local _opener
            if _cssh_require_https "OIDC verification URL" "${_vuri_complete:-$_vuri}" 2>/dev/null; then
                for _opener in xdg-open open sensible-browser; do
                    if command -v "$_opener" >/dev/null 2>&1; then
                        "$_opener" "${_vuri_complete:-$_vuri}" >/dev/null 2>&1 &
                        break
                    fi
                done
            fi
            ;;
    esac
    printf 'cssh: waiting for authorization (Ctrl-C to abort)...\n' >&2

    local _deadline=$((_now + _expires))
    while :; do
        sleep "$_interval"
        if [ "$(date +%s)" -ge "$_deadline" ]; then
            printf 'cssh: device code expired before authorization; run cssh --oauth again\n' >&2
            rm -f "$_tmp"; return 1
        fi
        _pcfg=$(
            _cssh_curl_cfg data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:device_code" || exit 1
            _cssh_curl_cfg data-urlencode "device_code=$_device_code" || exit 1
            _cssh_curl_cfg data-urlencode "client_id=$_cid" || exit 1
            if [ -n "$_secret" ]; then _cssh_curl_cfg data-urlencode "client_secret=$_secret" || exit 1; fi
        ) || { printf 'cssh: device token request holds a control character; refusing to send it\n' >&2; rm -f "$_tmp"; return 1; }
        _code=$(
            set -- -q --silent --show-error --connect-timeout 10 --max-time 30 --proto '=https' --proto-redir '=https' -o "$_tmp" -w '%{http_code}' -K -
            [ -n "$_cacert" ] && set -- "$@" --cacert "$_cacert"
            printf '%s\n' "$_pcfg" | curl "$@" "$_tok_ep"
        )
        if [ "$_code" = 200 ]; then
            local _out2; _out2=$(_cssh_oidc_store "$_tmp" ""); local _rc2=$?
            rm -f "$_tmp"
            [ "$_rc2" -eq 0 ] && [ -n "$_out2" ] && { printf '%s' "$_out2"; return 0; }
            return 1
        fi
        _err=$(jq -r '.error // empty' "$_tmp" 2>/dev/null)
        case "$_err" in
            authorization_pending) : ;;
            slow_down) _interval=$(_cssh_clamp_int $((_interval + 5)) 5 1 30) ;;
            access_denied) printf 'cssh: authorization denied at the identity provider\n' >&2; rm -f "$_tmp"; return 1 ;;
            expired_token) printf 'cssh: device code expired; run cssh --oauth again\n' >&2; rm -f "$_tmp"; return 1 ;;
            *) printf 'cssh: OIDC token error: %s\n' "$(printf '%s' "${_err:-HTTP $_code}" | _cssh_clean_line)" >&2; rm -f "$_tmp"; return 1 ;;
        esac
    done
}

# _cssh_policy_fingerprint prints the server's current authorization-policy
# fingerprint (GET /policy), or nothing when it cannot be learned without side
# effects: no usable credential (no Kerberos TGT, no cached OIDC token — it never
# prompts), a server that predates the endpoint (HTTP 404), jq missing, or any
# network error. It writes nothing to stderr. The caller treats "nothing" as
# "unknown" and keeps the pre-fingerprint cache behaviour.
#   $1 base URL   $2 CA bundle path (may be empty)   $3 auth mode (kerberos|oidc)
_cssh_policy_fingerprint() {
    local _url="$1" _cacert="$2" _mode="$3" _hdr=""
    command -v jq >/dev/null 2>&1 || return 0
    if [ "$_mode" = oidc ]; then
        local _tok
        _tok=$(_cssh_oidc_token 0 1 2>/dev/null) || return 0
        [ -n "$_tok" ] || return 0
        _hdr=$(_cssh_curl_cfg header "Authorization: Bearer $_tok") || return 0
    else
        command -v klist >/dev/null 2>&1 || return 0
        klist -s 2>/dev/null || return 0
    fi
    local _resp _code
    _resp=$(mktemp "${TMPDIR:-/tmp}/cssh-policy.XXXXXX" 2>/dev/null) || return 0
    _code=$(
        set -- -q --silent --connect-timeout 5 --max-time 5 --proto '=https' --proto-redir '=https' -o "$_resp" -w '%{http_code}'
        [ -n "$_cacert" ] && set -- "$@" --cacert "$_cacert"
        if [ -n "$_hdr" ]; then
            set -- "$@" -K -
        else
            set -- "$@" --negotiate -u :
        fi
        printf '%s\n' "$_hdr" | curl "$@" "${_url%/}/policy" 2>/dev/null
    )
    if [ "$_code" = 200 ]; then
        jq -r '.policy_fingerprint // empty' < "$_resp" 2>/dev/null
    fi
    rm -f "$_resp"
    return 0
}

# _cssh_absolute_file prints the absolute path of the existing file named by the
# relative path $1, resolved against the current directory, or nothing.
_cssh_absolute_file() {
    local _path="$1" _dir _abs
    [ -f "$_path" ] || return 0
    case "$_path" in
        */*) _dir=./${_path%/*} ;;
        *) _dir=. ;;
    esac
    # -P follows symlinks before `..`, as opening the file does.
    _abs=$(
        unset -f cd pwd 2>/dev/null || :
        unset CDPATH
        \cd -P -- "$_dir" >/dev/null 2>&1 && \pwd -P
    ) || return 0
    _abs=${_abs%/}/${_path##*/}
    [ "$_abs" -ef "$_path" ] && printf '%s' "$_abs"
    return 0
}

# Capture source path for bash/zsh; POSIX shells use the installed path or override.
# The renewal bridge later sources this path from whatever directory a session
# was started in, so a relative one is resolved here, while the directory it is
# relative to is still current.
if [ -n "${BASH_VERSION:-}" ]; then
    CSSH_SCRIPT_PATH="${CSSH_SCRIPT_PATH:-${BASH_SOURCE[0]}}"
elif [ -n "${ZSH_VERSION:-}" ]; then
    eval 'CSSH_SCRIPT_PATH="${CSSH_SCRIPT_PATH:-${(%):-%x}}"'
else
    CSSH_SCRIPT_PATH="${CSSH_SCRIPT_PATH:-/etc/profile.d/cssh.sh}"
fi
case "$CSSH_SCRIPT_PATH" in
    /*) ;;
    *) CSSH_SCRIPT_PATH=$(_cssh_absolute_file "$CSSH_SCRIPT_PATH") ;;
esac
cssh() {
    if [ "${1:-}" = --extend ]; then
        if [ "$#" -ne 1 ]; then
            printf 'cssh: --extend accepts no arguments\n' >&2
            return 2
        fi
        command logsh extend
        return $?
    fi
    _cssh_usage() {
        cat >&2 <<'EOF'
Usage: cssh [--principals u1,u2] [--pubkey PATH] [--url URL] [--cacert PATH] [--force] [--sign-only] [--all-principals] [--self] [--oauth] [--verbose] [--] HOST [SSH_ARGS...]

Flags:
  --extend           renew the current remote session (no other arguments)
  --principals u1,u2  request specific cert principals
  --pubkey PATH       sign this public key (overrides CSSH_PUBKEY)
  --url URL           Cerberus base URL (overrides CERBERUS_URL)
  --cacert PATH       CA bundle for the API's TLS cert (overrides CERBERUS_CACERT)
  --force             re-sign even if the cached cert is still valid
  --sign-only         fetch/refresh the cert and exit without running ssh;
                      silent unless --verbose (HOST optional, used for principal)
  --all-principals    cert for every principal in your first group; requires
                      --sign-only, mutually exclusive with --principals
  --self              fetch a cert for your own identity (server issues for your
                      uid); requires --sign-only, excl. --principals/--all-principals
  --oauth             authenticate with OIDC (device flow) instead of Kerberos
                      (needs CSSH_OIDC_ISSUER + CSSH_OIDC_CLIENT_ID)
  --verbose           print the cert path in --sign-only mode
  --                  end of cssh flags; remainder passed to ssh

Env: CERBERUS_URL CERBERUS_CACERT CSSH_PUBKEY CSSH_REFRESH_BEFORE CSSH_PRINCIPALS
     CSSH_AUTH CSSH_OIDC_ISSUER CSSH_OIDC_CLIENT_ID CSSH_OIDC_SCOPE CSSH_OIDC_AUDIENCE
     CSSH_TITLE
EOF
    }

    _cssh_check_krb() {
        # `klist -s` exits 0 only when the cache holds a non-expired TGT
        # (krbtgt/REALM@REALM). It silently lumps together "no cache",
        # "cache with no TGT", and "TGT expired" — fine for the gating
        # decision, useless for the user. Distinguish them so the error
        # tells them what to fix, not just that something is wrong.
        if ! command -v klist >/dev/null 2>&1; then
            printf 'cssh: klist not found; install krb5-workstation (or krb5-user)\n' >&2
            return 1
        fi
        if klist -s 2>/dev/null; then
            return 0
        fi
        local out princ tgt_line tgt_expiry
        if ! out=$(klist 2>/dev/null); then
            printf 'cssh: no Kerberos credential cache (run: kinit)\n' >&2
            return 1
        fi
        princ=$(printf '%s\n' "$out" | awk -F': +' '/Default principal/ {print $2; exit}')
        # MIT and Heimdal both put two timestamps before "krbtgt/...".
        # Pull the second one (the expiry) for the error message.
        tgt_line=$(printf '%s\n' "$out" \
            | awk '/krbtgt\// {sub(/^[[:space:]]+/,""); print; exit}')
        tgt_expiry=$(printf '%s\n' "$tgt_line" | awk '{print $3, $4}')
        if [ -n "$princ" ] && [ -n "$tgt_line" ]; then
            printf 'cssh: TGT for %s is expired (expired %s) — run: kinit\n' \
                "$princ" "${tgt_expiry:-unknown}" >&2
        elif [ -n "$princ" ]; then
            printf 'cssh: no valid TGT for %s — run: kinit\n' "$princ" >&2
        else
            printf 'cssh: Kerberos cache has no valid TGT — run: kinit\n' >&2
        fi
        return 1
    }

    if [ $# -eq 0 ]; then
        _cssh_usage
        unset -f _cssh_usage _cssh_check_krb
        return 2
    fi

    local pubkey="${CSSH_PUBKEY:-$HOME/.ssh/id_ecdsa.pub}"
    local cerberus_url="${CERBERUS_URL:-}"
    local cacert="${CERBERUS_CACERT:-}"
    local refresh_before="${CSSH_REFRESH_BEFORE:-300}"
    local principals="${CSSH_PRINCIPALS:-}"
    local force=0
    local sign_only=0
    local all_principals=0
    local self_req=0
    local principals_set_by_flag=0
    local verbose=0
    local auth_mode="${CSSH_AUTH:-kerberos}"

    # Reject a non-integer CSSH_REFRESH_BEFORE before it reaches arithmetic.
    case "$refresh_before" in
        ''|*[!0-9]*) refresh_before=300 ;;
    esac

    while [ $# -gt 0 ]; do
        case "$1" in
            # A value-taking option as the last argument has no value to take;
            # `shift 2` would fail and leave the arguments unchanged, spinning
            # this loop forever. Say so and stop.
            --principals|--pubkey|--url|--cacert)
                if [ $# -lt 2 ]; then
                    printf 'cssh: %s requires a value\n' "$1" >&2
                    _cssh_usage
                    unset -f _cssh_usage _cssh_check_krb
                    return 2
                fi
                ;;
        esac
        case "$1" in
            --principals)   principals="$2"; principals_set_by_flag=1; shift 2 ;;
            --principals=*) principals="${1#--principals=}"; principals_set_by_flag=1; shift ;;
            --pubkey)       pubkey="$2"; shift 2 ;;
            --pubkey=*)     pubkey="${1#--pubkey=}"; shift ;;
            --url)          cerberus_url="$2"; shift 2 ;;
            --url=*)        cerberus_url="${1#--url=}"; shift ;;
            --cacert)       cacert="$2"; shift 2 ;;
            --cacert=*)     cacert="${1#--cacert=}"; shift ;;
            --force)        force=1; shift ;;
            --sign-only)    sign_only=1; shift ;;
            --all-principals) all_principals=1; shift ;;
            --self)         self_req=1; shift ;;
            --oauth)        auth_mode=oidc; shift ;;
            --verbose)      verbose=1; shift ;;
            -h|--help)      _cssh_usage; unset -f _cssh_usage _cssh_check_krb; return 0 ;;
            --)             shift; break ;;
            *)              break ;;
        esac
    done
    unset -f _cssh_usage

    # Authentication method: kerberos (default, SPNEGO) or oidc (Bearer token via
    # the OAuth device flow). --oauth sets oidc for one call; CSSH_AUTH sets the
    # default. Anything else is an operator typo — fail loudly.
    case "$auth_mode" in
        kerberos|oidc) ;;
        *)
            printf 'cssh: invalid CSSH_AUTH=%s (expected "kerberos" or "oidc")\n' "$auth_mode" >&2
            unset -f _cssh_check_krb
            return 2
            ;;
    esac

    # --all-principals mints a broad cert (every principal in your first Cerberus
    # group) for pre-authentication. Require --sign-only (you're staging a cert
    # for other tools, not opening one interactive session), and forbid pairing
    # it with an explicit --principals. A CSSH_PRINCIPALS default is simply
    # ignored (not an error) so this works in a shell that exports one.
    if [ "$all_principals" -ne 0 ]; then
        if [ "$sign_only" -eq 0 ]; then
            printf 'cssh: --all-principals requires --sign-only\n' >&2
            unset -f _cssh_check_krb
            return 2
        fi
        if [ "$principals_set_by_flag" -ne 0 ]; then
            printf 'cssh: --all-principals and --principals are mutually exclusive\n' >&2
            unset -f _cssh_check_krb
            return 2
        fi
        principals=   # the server expands the whole group; send no principals
    fi

    # --self explicitly requests a cert for your own identity (the server derives
    # the uid from your Kerberos principal). Require --sign-only: it means "hand
    # me my own cert", not "connect". To simply connect as yourself, run cssh
    # normally (cssh you@host / cssh host) — the server accepts a request for your
    # own uid via self_principal without any flag. Mutually exclusive with
    # --all-principals and --principals; a CSSH_PRINCIPALS default is ignored.
    if [ "$self_req" -ne 0 ]; then
        if [ "$sign_only" -eq 0 ]; then
            printf 'cssh: --self requires --sign-only (to connect as yourself, run cssh normally)\n' >&2
            unset -f _cssh_check_krb
            return 2
        fi
        if [ "$all_principals" -ne 0 ]; then
            printf 'cssh: --self and --all-principals are mutually exclusive\n' >&2
            unset -f _cssh_check_krb
            return 2
        fi
        if [ "$principals_set_by_flag" -ne 0 ]; then
            printf 'cssh: --self and --principals are mutually exclusive\n' >&2
            unset -f _cssh_check_krb
            return 2
        fi
        principals=   # the server issues for the caller's own uid
    fi

    # If the caller didn't pin principals, ask ssh itself who the target login
    # user is. This handles user@host, -l USER, and ssh_config User blocks
    # uniformly — re-parsing ssh's arg grammar in shell would be fragile. Fall
    # back to the local login name (USER, or `id -un` if USER is unset). Skipped
    # for --all-principals / --self, which send no principals at all.
    if [ "$all_principals" -eq 0 ] && [ "$self_req" -eq 0 ] && [ -z "$principals" ]; then
        if [ $# -gt 0 ]; then
            principals=$(ssh -G "$@" 2>/dev/null \
                | awk '/^user /{print $2; exit}')
        fi
        : "${principals:=${USER:-$(id -un 2>/dev/null)}}"
    fi

    if [ -z "$cerberus_url" ]; then
        printf 'cssh: CERBERUS_URL not set (set it in /etc/profile.d/cerberus-env.sh, export CERBERUS_URL, or use --url)\n' >&2
        unset -f _cssh_check_krb
        return 2
    fi
    if ! _cssh_require_https "CERBERUS_URL (or --url)" "$cerberus_url"; then
        unset -f _cssh_check_krb
        return 2
    fi
    # The key file is uploaded to the server as is, so the path has to name the
    # public half. Without a .pub suffix `${pubkey%.pub}` below would also make the
    # private key and the upload one and the same file.
    case "$pubkey" in
        ?*.pub) ;;
        *)
            printf 'cssh: the public key path must end in .pub; pass the .pub file, not the private key: %s\n' "$pubkey" >&2
            unset -f _cssh_check_krb
            return 2
            ;;
    esac
    local privkey="${pubkey%.pub}"

    # Auto-generate an ECDSA P-384 keypair when NEITHER half exists, so a first-time
    # user doesn't have to run ssh-keygen by hand. Only when both are absent — a
    # half-present key (one file missing) is left alone and surfaces as the
    # readability error below, never silently clobbered. Opt out with
    # CSSH_AUTOGEN=0 (or false/no/off). The generated key is passphraseless:
    # cssh is non-interactive and the short-lived cert is the real credential.
    if [ ! -e "$pubkey" ] && [ ! -e "$privkey" ]; then
        case "${CSSH_AUTOGEN:-1}" in
            0|false|no|off|FALSE|NO|OFF) : ;; # disabled — fall through to the error
            *)
                local keydir keydir_created=0
                keydir=$(dirname "$privkey")
                if [ ! -d "$keydir" ]; then
                    if ! mkdir -p "$keydir" 2>/dev/null; then
                        printf 'cssh: cannot create key directory: %s\n' "$keydir" >&2
                        unset -f _cssh_check_krb
                        return 1
                    fi
                    keydir_created=1
                fi
                # Tighten only a directory this call created. One that already
                # existed (a shared directory, or "." when the key path has no
                # directory part) is not cssh's to re-permission.
                [ "$keydir_created" -eq 0 ] || chmod 700 "$keydir" 2>/dev/null
                printf 'cssh: no SSH key at %s; generating an ECDSA P-384 keypair (set CSSH_AUTOGEN=0 to disable)\n' "$privkey" >&2
                if ! ssh-keygen -t ecdsa -b 384 -f "$privkey" -N '' \
                    -C "cssh ${USER:-$(id -un 2>/dev/null)}" >/dev/null 2>&1; then
                    printf 'cssh: failed to generate SSH key at %s\n' "$privkey" >&2
                    unset -f _cssh_check_krb
                    return 1
                fi
                ;;
        esac
    fi

    if [ ! -r "$pubkey" ]; then
        printf 'cssh: public key not readable: %s\n' "$pubkey" >&2
        unset -f _cssh_check_krb
        return 2
    fi
    if [ ! -r "$privkey" ]; then
        printf 'cssh: matching private key not readable: %s\n' "$privkey" >&2
        unset -f _cssh_check_krb
        return 2
    fi

    if [ -n "${CSSH_CERT_OUTPUT:-}" ] && [ "$sign_only" -eq 0 ]; then
        printf 'cssh: internal certificate output requires --sign-only\n' >&2
        return 2
    fi
    local cert="${CSSH_CERT_OUTPUT:-${privkey}-cert.pub}"
    # Cerberus may issue a different principal than the one requested when the
    # matched group maps it (`root: global-root` in allowed_principals), so the
    # cert's own principal list is not a reliable record of what we asked for.
    # After each sign we record "<serial> <policy-fingerprint> <requested-set>"
    # here ("-" for an unknown fingerprint or an all/self request) and use it
    # for the refresh decision below; see docs/cssh.md "Cache".
    local sidecar="${CSSH_CERT_OUTPUT:-${privkey}-cert}.requested"

    # Sorted, deduplicated requested set (comma-joined, trailing comma), used by
    # the refresh decision and recorded in the sidecar after an explicit sign.
    local req_princ=""
    if [ "$all_principals" -eq 0 ] && [ "$self_req" -eq 0 ]; then
        req_princ=$(printf '%s' "$principals" | tr ',' '\n' | awk 'NF' | sort -u | tr '\n' ',')
    fi

    # Refresh decision, from ssh-keygen -L on the cached cert. Re-sign when the
    # cert is missing/unparseable, when its principal set no longer matches what
    # we're requesting, when it is expiring within refresh_before, or when the
    # server's authorization policy has changed since it was issued. Any parse
    # failure re-signs rather than reuse a cert we can't reason about.
    #
    # The principal check is what makes a principalA -> principalB switch work:
    # a cert minted for principalA cannot authenticate a request for principalB.
    # We compare sorted sets, so order and duplicates don't matter. Because the
    # server may issue a mapped name (root -> global-root), the comparison
    # target is the sidecar's record of what the cached cert was requested for
    # when available, else the cert's own principals.
    local need_sign=$force
    if [ "$need_sign" -eq 0 ]; then
        if [ ! -s "$cert" ]; then
            need_sign=1
        else
            local cert_info
            cert_info=$(ssh-keygen -L -f "$cert" 2>/dev/null)
            if [ -z "$cert_info" ]; then
                need_sign=1
            else
                local cert_princ
                # Extract the cert's principal list: the lines indented under
                # "Principals:". The block ends at the next line indented like a
                # header, never because of what a line says: a principal may hold
                # a colon or read like a header. A header is recognised only at
                # the header indentation (that of the first indented line). A
                # shallower line can only be the rest of a principal holding a
                # newline, so it stays in the block and is counted.
                cert_princ=$(printf '%s\n' "$cert_info" | awk '
                    !NF { next }
                    { d = match($0, /[^[:space:]]/) - 1 }
                    !hdr && d > 0 { hdr = d }
                    d == hdr {
                        p = /^[[:space:]]*Principals:/
                        if (p) {
                            rest=$0; sub(/^[[:space:]]*Principals:[[:space:]]*/,"",rest)
                            if (rest!="" && rest!="(none)") print rest
                        }
                        next
                    }
                    p { gsub(/^[[:space:]]+/,""); print }
                ' | sort -u | tr '\n' ',')
                # Prefer the sidecar's record of what this exact cert (by serial)
                # was requested for, and under which server policy it was issued.
                # Lines are "<serial> <fingerprint> <requested-set>" (v2) or
                # "<serial> <requested-set>" (v1, before policy fingerprints); "-"
                # stands for an absent fingerprint or an all/self request. A
                # missing/stale/unparseable sidecar falls back to comparing
                # against the cert's own principals — never to reuse.
                local cert_serial cached_req cached_fp=""
                cert_serial=$(printf '%s\n' "$cert_info" | awk '/^[[:space:]]+Serial:/ {print $2; exit}')
                cached_req=$cert_princ
                if [ -n "$cert_serial" ] && [ -r "$sidecar" ]; then
                    local sc_serial="" sc_f2="" sc_f3="" sc_set=""
                    read -r sc_serial sc_f2 sc_f3 < "$sidecar" 2>/dev/null
                    if [ "$sc_serial" = "$cert_serial" ]; then
                        if [ -n "$sc_f3" ]; then
                            cached_fp=$sc_f2; sc_set=$sc_f3
                        else
                            sc_set=$sc_f2
                        fi
                        if [ -n "$sc_set" ] && [ "$sc_set" != "-" ]; then
                            cached_req=$sc_set
                        fi
                    fi
                fi
                # --all-principals / --self have no fixed requested set to compare
                # against (the server derives the principals), so their certs are
                # cached on expiry and policy alone.
                if [ "$all_principals" -eq 0 ] && [ "$self_req" -eq 0 ] && [ "$req_princ" != "$cached_req" ]; then
                    need_sign=1
                else
                    local valid_to
                    valid_to=$(printf '%s\n' "$cert_info" \
                        | awk '/^[[:space:]]+Valid:/ {print $NF; exit}')
                    if [ -z "$valid_to" ]; then
                        need_sign=1
                    elif [ "$valid_to" = "forever" ]; then
                        : # never expires; reuse
                    else
                        local valid_epoch now
                        # GNU date first (`-d`), then BSD/macOS (`-j -f`); if
                        # neither parses the timestamp we fall back to 0, which
                        # forces a re-sign.
                        valid_epoch=$(date -d "$valid_to" +%s 2>/dev/null \
                            || date -j -f '%Y-%m-%dT%H:%M:%S' "$valid_to" +%s 2>/dev/null \
                            || printf '0')
                        now=$(date +%s)
                        if [ "$valid_epoch" -le $((now + refresh_before)) ]; then
                            need_sign=1
                        fi
                    fi
                fi
                # Policy check, last because it costs a network round trip and
                # only matters when everything local says "reuse": a cached cert
                # issued under an authorization policy that has since changed
                # (e.g. a principal mapping enabled after it was minted) must not
                # ride out its validity window. The sidecar holds the fingerprint
                # the server returned at sign time; GET /policy (authenticated,
                # cheap, no enclave, not rate-limited) returns the current one.
                # Missing or "-" (pre-feature cert, v1 sidecar) or different →
                # re-sign. Unknowable now (no credential, pre-feature server,
                # network error) → keep the cert, exactly as before this check.
                if [ "$need_sign" -eq 0 ]; then
                    local cur_fp
                    cur_fp=$(_cssh_policy_fingerprint "$cerberus_url" "$cacert" "$auth_mode")
                    if [ -n "$cur_fp" ]; then
                        if [ -z "$cached_fp" ] || [ "$cached_fp" = "-" ] || [ "$cached_fp" != "$cur_fp" ]; then
                            need_sign=1
                        fi
                    fi
                fi
            fi
        fi
    fi

    if [ "$need_sign" -ne 0 ]; then
        if ! command -v jq >/dev/null 2>&1; then
            printf 'cssh: jq is required for JSON parsing\n' >&2
            unset -f _cssh_check_krb
            return 1
        fi
        # Whatever is read from $pubkey goes to the server: make sure it is a
        # public key and nothing else (a private key under a .pub name, extra lines).
        if ! _cssh_pubkey_file_ok "$pubkey"; then
            printf 'cssh: %s is not a single-line public key (<type> <base64> [comment]); refusing to send it\n' "$pubkey" >&2
            unset -f _cssh_check_krb
            return 2
        fi
        # Build the request body first so an empty principal set fails fast,
        # before any (possibly interactive) authentication.
        local req_json
        if [ "$self_req" -ne 0 ]; then
            req_json=$(jq -nc --rawfile k "$pubkey" '{ssh_key: $k, self_principal: true}')
        elif [ "$all_principals" -ne 0 ]; then
            req_json=$(jq -nc --rawfile k "$pubkey" '{ssh_key: $k, all_principals: true}')
        else
            local principals_json
            principals_json=$(printf '%s' "$principals" \
                | jq -Rc 'split(",") | map(select(length > 0))')
            if [ "$(printf '%s' "$principals_json" | jq 'length')" -eq 0 ]; then
                printf 'cssh: principals list is empty (set CSSH_PRINCIPALS or pass --principals)\n' >&2
                unset -f _cssh_check_krb
                return 2
            fi
            req_json=$(jq -nc --rawfile k "$pubkey" --argjson p "$principals_json" '{ssh_key: $k, principals: $p}')
        fi

        # Resolve the Authorization credential. Kerberos uses curl's SPNEGO
        # negotiate; OIDC obtains a bearer token via the device flow (cached and
        # silently refreshed) and sends it as an Authorization: Bearer header.
        # The renewal bridge sets CSSH_CERT_OUTPUT: it runs cssh unattended while a
        # remote session is open, so it may refresh a token silently but must
        # never start an interactive device login (a remote peer that can trigger
        # renewals could otherwise spam sign-in prompts on this workstation).
        local auth_header="" token="" oidc_mode=0
        [ -z "${CSSH_CERT_OUTPUT:-}" ] || oidc_mode=2
        if [ "$auth_mode" = oidc ]; then
            token=$(_cssh_oidc_token 0 "$oidc_mode")
            if [ $? -ne 0 ] || [ -z "$token" ]; then
                unset -f _cssh_check_krb
                return 1
            fi
            auth_header="Bearer $token"
        else
            if ! _cssh_check_krb; then
                unset -f _cssh_check_krb
                return 1
            fi
        fi

        local resp http_code curl_rc sign_try=0
        resp=$(mktemp "${TMPDIR:-/tmp}/cssh.XXXXXX") || { unset -f _cssh_check_krb; return 1; }
        # curl args are assembled with `set --` inside a command substitution so
        # the optional --cacert and the auth style are appended without the
        # ${cacert:+...} word-splitting idiom (which native zsh does not split).
        # `set --` runs in the $(...) subshell, so cssh's own positional args
        # (the ssh command line) are left intact. A rejected OIDC token (401) may
        # be stale/expired-early, so refresh once and retry the request.
        # The bearer token goes to curl as a config line on stdin, never as a
        # -H argument (see _cssh_curl_cfg).
        local auth_cfg=""
        while :; do
            if [ -n "$auth_header" ]; then
                auth_cfg=$(_cssh_curl_cfg header "Authorization: $auth_header") || {
                    printf 'cssh: bearer token holds a control character; refusing to send it\n' >&2
                    rm -f "$resp"
                    unset -f _cssh_check_krb
                    return 1
                }
            fi
            http_code=$(
                set -- -q --silent --show-error --connect-timeout 10 --max-time 30 \
                    -H 'Content-Type: application/json' \
                    --data-binary "$req_json" \
                    --proto '=https' --proto-redir '=https' \
                    -o "$resp" -w '%{http_code}'
                [ -n "$cacert" ] && set -- "$@" --cacert "$cacert"
                if [ -n "$auth_header" ]; then
                    set -- "$@" -K -
                else
                    set -- "$@" --negotiate -u :
                fi
                printf '%s\n' "$auth_cfg" | curl "$@" "${cerberus_url%/}/sign"
            )
            curl_rc=$?
            if [ "$auth_mode" = oidc ] && [ "$curl_rc" -eq 0 ] && [ "$http_code" = 401 ] && [ "$sign_try" -eq 0 ]; then
                sign_try=1
                token=$(_cssh_oidc_token 1 "$oidc_mode")
                if [ $? -eq 0 ] && [ -n "$token" ]; then
                    auth_header="Bearer $token"
                    continue
                fi
            fi
            break
        done

        if [ "$curl_rc" -ne 0 ] || [ "$http_code" != "200" ]; then
            local err
            err=$(jq -r '.error // empty' < "$resp" 2>/dev/null)
            [ -z "$err" ] && err=$(cat "$resp")
            err=$(printf '%s' "$err" | _cssh_clean)   # server text: no terminal escapes
            printf 'cssh: signing failed (HTTP %s, curl=%d): %s\n' \
                "$http_code" "$curl_rc" "$err" >&2
            rm -f "$resp"
            unset -f _cssh_check_krb
            return 1
        fi

        local signed_key new_fp
        signed_key=$(jq -r '.signed_key // empty' < "$resp")
        # The policy fingerprint the server applied; "-" when the server predates
        # policy fingerprints, so the sidecar line always has three fields.
        new_fp=$(jq -r '.policy_fingerprint // empty' < "$resp" 2>/dev/null)
        [ -n "$new_fp" ] || new_fp='-'
        rm -f "$resp"
        if [ -z "$signed_key" ]; then
            printf 'cssh: empty signed_key in response\n' >&2
            unset -f _cssh_check_krb
            return 1
        fi

        # Atomic write so a partial cert never lands on disk. mktemp on the
        # destination FS keeps `mv` atomic; $$ alone collides on parallel calls
        # from the same shell. `>|` overrides zsh noclobber for the mktemp'd file.
        local tmp_cert
        tmp_cert=$(mktemp "${cert}.XXXXXX") || { unset -f _cssh_check_krb; return 1; }
        if ! printf '%s\n' "$signed_key" >| "$tmp_cert"; then
            rm -f "$tmp_cert"
            unset -f _cssh_check_krb
            return 1
        fi
        # Validate that what we got is actually a parseable cert before publishing,
        # and capture its serial from OUR private temp file in the same pass:
        # re-reading $cert after the rename could observe a cert a concurrent
        # cssh for the same key just installed, and pair its serial with our
        # requested set. An unparseable cert yields no dump at all.
        local tmp_info new_serial
        tmp_info=$(ssh-keygen -L -f "$tmp_cert" 2>/dev/null)
        if [ -z "$tmp_info" ]; then
            printf 'cssh: server returned unparseable certificate; discarding\n' >&2
            rm -f "$tmp_cert"
            unset -f _cssh_check_krb
            return 1
        fi
        new_serial=$(printf '%s\n' "$tmp_info" | awk '/^[[:space:]]+Serial:/ {print $2; exit}')
        chmod 0600 "$tmp_cert"
        if ! mv -f "$tmp_cert" "$cert"; then
            rm -f "$tmp_cert"
            unset -f _cssh_check_krb
            return 1
        fi

        # Record what this cert was requested for and the policy it was issued
        # under (see the refresh decision above): "<serial> <fingerprint>
        # <requested-set>", with "-" for --all-principals/--self, whose requested
        # set the server derives. Best-effort: a failure here only costs one
        # extra re-sign later, but a sidecar we could not refresh must not
        # outlive the cert it described.
        local sc_req="$req_princ" tmp_side written=0
        if [ "$all_principals" -ne 0 ] || [ "$self_req" -ne 0 ]; then
            sc_req='-'
        fi
        if [ -n "$new_serial" ] && tmp_side=$(mktemp "${sidecar}.XXXXXX" 2>/dev/null); then
            if printf '%s %s %s\n' "$new_serial" "$new_fp" "$sc_req" >| "$tmp_side" \
                && chmod 0600 "$tmp_side" && mv -f "$tmp_side" "$sidecar"; then
                written=1
            else
                rm -f "$tmp_side" 2>/dev/null
            fi
        fi
        [ "$written" -eq 1 ] || rm -f "$sidecar" 2>/dev/null
    fi

    unset -f _cssh_check_krb

    # Pre-authenticate mode: the cert is now on disk at $cert (adjacent to the
    # private key), so ssh/scp/sftp/rsync -e ssh/git pick it up automatically
    # when they use $privkey. Do NOT connect. Any HOST/SSH_ARGS were only used
    # above to resolve the principal. Stay silent by default; print the cert path
    # only with --verbose (so `cert=$(cssh --sign-only --verbose)` still works).
    if [ "$sign_only" -ne 0 ]; then
        if [ "$verbose" -ne 0 ]; then
            printf '%s\n' "$cert"
        fi
        return 0
    fi

    # A group may tell us which account this certificate is for. The
    # login_as_issued rule adds the extension below, meaning "the single
    # principal in this cert is the account to log into". That is what lets a
    # request for a mode name land on the account the mapping actually issued:
    # `cssh root-ro@host` against a `root-ro: $self` mapping yields a cert for
    # your own uid, and the session should go to your account, not to a
    # non-existent "root-ro". Applied only to an unambiguous single-principal
    # cert, and always announced — a silent account switch is the one failure
    # this must not cause. One ssh-keygen call: the cached-cert path above may
    # not have run (the cert can have just been signed), so read it here.
    local login_as="" connect_info connect_exts
    connect_info=$(ssh-keygen -L -f "$cert" 2>/dev/null)
    # Blocks are delimited by indentation, as for the cached principals above: a
    # valued extension prints as "name UNKNOWN OPTION: <hex> (len N)".
    connect_exts=$(printf '%s\n' "$connect_info" | awk '
            !NF { next }
            { d = match($0, /[^[:space:]]/) - 1 }
            !hdr && d > 0 { hdr = d }
            d == hdr { p = /^[[:space:]]*Extensions:/; next }
            p { print $1 }
        ')
    if printf '%s\n' "$connect_exts" | grep -Fxq 'login-as-principal@cerberus'; then
        local connect_princs princ_count
        connect_princs=$(printf '%s\n' "$connect_info" | awk '
            !NF { next }
            { d = match($0, /[^[:space:]]/) - 1 }
            !hdr && d > 0 { hdr = d }
            d == hdr {
                p = /^[[:space:]]*Principals:/
                if (p) {
                    rest=$0; sub(/^[[:space:]]*Principals:[[:space:]]*/,"",rest)
                    if (rest!="" && rest!="(none)") print rest
                }
                next
            }
            p { gsub(/^[[:space:]]+/,""); print }
        ' | awk 'NF')
        princ_count=$(printf '%s\n' "$connect_princs" | awk 'NF' | wc -l | tr -d ' ')
        if [ "$princ_count" -eq 1 ]; then
            login_as=$(printf '%s\n' "$connect_princs" | awk 'NF{print; exit}')
        else
            printf 'cssh: certificate asks to set the login name but carries %s principals; connecting unchanged\n' \
                "$princ_count" >&2
        fi
    fi
    if [ -n "$login_as" ]; then
        # The principal is the server's to choose and goes to ssh as an option
        # value, where a ProxyCommand or Match exec template may expand it. Do not
        # connect with anything but a plain name, and do not quietly fall back to
        # the name the user typed either: the cert is not what they asked for.
        if ! _cssh_login_name_ok "$login_as"; then
            printf "cssh: the certificate's principal is not a usable login name: %s\n" \
                "$(printf '%s' "$login_as" | _cssh_clean_line)" >&2
            return 1
        fi
        # -o User= outranks both `user@host` and a later -l, so the user's own
        # arguments are left untouched. Prepending keeps a single ssh call.
        local resolved_login
        resolved_login=$(ssh -G "$@" 2>/dev/null | awk '/^user /{print $2; exit}')
        if [ "$resolved_login" != "$login_as" ]; then
            printf 'cssh: certificate sets the login name; connecting as %s\n' \
                "$(printf '%s' "$login_as" | _cssh_clean_line)" >&2
        fi
        set -- -o User="$login_as" "$@"
    fi

    # The Cerberus-signed cert is the only identity cssh uses. IdentitiesOnly=yes
    # prevents ssh from trying agent keys or any IdentityFile entries from
    # ~/.ssh/config; -i pins the key, and CertificateFile is passed explicitly so
    # the binding survives a non-standard CSSH_PUBKEY path.
    # The helper inspects the binary cert extension values, and owns cleanup.
    #
    # A renewable certificate needs that helper: it is the local half of the
    # renewal bridge. Without it the session still opens over plain ssh, but
    # `cssh --extend` inside it can only fail with "no renewal bridge" -- and
    # nothing would say why until the user tried to extend, on the server,
    # where the fix is not. Say so here, on the machine that needs it.
    #
    # The helper also needs cssh.sh by absolute path: it sources it from this
    # directory when a renewal is asked for. Checked again here because the
    # variable can have changed since this file was sourced.
    local use_helper=0 script_ok=0
    case "${CSSH_SCRIPT_PATH:-}" in
        /*) [ ! -f "$CSSH_SCRIPT_PATH" ] || script_ok=1 ;;
    esac
    if ! command -v cerberus-session >/dev/null 2>&1; then
        if printf '%s\n' "$connect_exts" | grep -Fxq 'permit-session-renewal@cerberus'; then
            printf "cssh: this certificate permits session renewal, but cerberus-session is not installed; 'cssh --extend' will not work in this session (install cerberus-client 0.14.0 or later)\n" >&2
        fi
    elif [ "$script_ok" -eq 1 ]; then
        use_helper=1
    elif printf '%s\n' "$connect_exts" | grep -Fxq 'permit-session-renewal@cerberus'; then
        printf "cssh: this certificate permits session renewal, but CSSH_SCRIPT_PATH is not an absolute path to a file; 'cssh --extend' will not work in this session\n" >&2
    fi

    # CSSH_TITLE names the terminal after this session. It is worked out here,
    # with the login name final, so %r is the account the session really opens.
    # The escape sequences go to stdout and only when that is a terminal with a
    # title to set: a pipe or a file would receive them as data, a dumb terminal
    # would show them as text. A format that cannot be expanded costs the title,
    # never the login.
    local title="" title_cfg title_host title_typed
    if [ -n "${CSSH_TITLE:-}" ] && [ -t 1 ]; then
        case "${TERM:-dumb}" in
            dumb|linux) ;;
            *)
                title_cfg=$(ssh -G "$@" 2>/dev/null)
                title_host=$(printf '%s\n' "$title_cfg" | awk '$1 == "hostname" {print $2; exit}')
                title_typed=$(printf '%s\n' "$title_cfg" | awk '$1 == "host" {print $2; exit}')
                if ! title=$(_cssh_title_expand "$CSSH_TITLE" \
                        "$(printf '%s\n' "$title_cfg" | awk '$1 == "user" {print $2; exit}')" \
                        "$title_host" "${title_typed:-$title_host}" \
                        "${USER:-$(id -un 2>/dev/null)}"); then
                    printf 'cssh: CSSH_TITLE has an unknown token (known: %%r %%h %%n %%u %%%%); leaving the terminal title alone\n' >&2
                    title=""
                fi
                ;;
        esac
    fi
    if [ -n "$title" ]; then
        # Save the title the terminal has (XTWINOPS 22), then set ours (OSC 0).
        printf '\033[22;0t\033]0;%s\007' "$title"
    fi

    local rc
    if [ "$use_helper" -eq 1 ]; then
        command cerberus-session --cert "$cert" --key "$privkey" \
            --script "$CSSH_SCRIPT_PATH" --pubkey "$pubkey" --url "$cerberus_url" \
            --cacert "$cacert" --auth "$auth_mode" --principals "$principals" -- "$@"
        rc=$?
    else
        command ssh \
            -o IdentitiesOnly=yes \
            -o PreferredAuthentications=publickey \
            -i "$privkey" \
            -o CertificateFile="$cert" \
            "$@"
        rc=$?
    fi
    # Put the saved title back (XTWINOPS 23).
    [ -z "$title" ] || printf '\033[23;0t'
    return "$rc"
}
