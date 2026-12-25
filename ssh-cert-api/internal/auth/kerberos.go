// Package auth verifies SPNEGO Kerberos credentials on incoming HTTPS
// requests and produces an authenticated principal for downstream authz.
// The keytab is loaded once at startup; its file permissions are checked
// to reject group- or world-readable keytabs before the service accepts
// its first request.
package auth

import (
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/pkilar/cerberus/logging"

	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/service"
	"github.com/jcmturner/gokrb5/v8/spnego"
)

// errNotNegTokenInit is returned by parseSPNEGOAPReq when the client sent a
// NegTokenResp continuation token where an initial token was expected.
var errNotNegTokenInit = errors.New("expected NegTokenInit, got NegTokenResp")

// ErrNoAuthorizationHeader is returned by AuthenticateRequest when the
// request carries no Authorization header. This is the expected first leg
// of every SPNEGO exchange (the client sends an empty request to discover
// the WWW-Authenticate: Negotiate challenge), so callers that distinguish
// "challenge round-trip" from "rejected token" should match this sentinel
// with errors.Is rather than treating every error as a failure.
var ErrNoAuthorizationHeader = errors.New("missing Authorization header")

// Refusals AuthenticateRequest makes itself, as opposed to the ones the
// Kerberos library returns. They are distinct values so a test can tell which
// check refused a request.
var (
	errShortCiphertext      = errors.New("AP-REQ verification failed: encrypted part is too short")
	errKerberosLibraryPanic = errors.New("AP-REQ verification failed: malformed token")
	errClientNameRefused    = errors.New("AP-REQ verification failed: client name is not a one-part principal name")
	errPACNameMismatch      = errors.New("AP-REQ verification failed: client name does not match the account named in the ticket's PAC")
	errPACMissing           = errors.New("AP-REQ verification failed: ticket has no PAC and its realm must present one")
)

// minCiphertextLen is the shortest ticket or authenticator ciphertext handed to
// the Kerberos library. The library strips the checksum by slicing before it
// looks at the length, so a ciphertext shorter than its encryption type's
// checksum (12 to 24 bytes, depending on the type) panics, and the ticket is
// decrypted before anything is authenticated. Every supported type needs more
// than 24 bytes for a checksum, a confounder and one byte of data, so nothing
// genuine is this short.
const minCiphertextLen = 24

// maxReportedRealms bounds how many realms are remembered as already reported
// by auth.kerberos.pac_not_required.
const maxReportedRealms = 64

type Authenticator interface {
	AuthenticateRequest(r *http.Request) (*AuthenticatedUser, error)
}

var _ Authenticator = (*KerberosAuthenticator)(nil)

type KerberosAuthenticator struct {
	keytab   *keytab.Keytab
	spnego   *spnego.SPNEGO
	settings *service.Settings

	// requirePAC lists the realms whose tickets must carry a PAC.
	requirePAC []string

	// reported holds the realms already named by auth.kerberos.pac_not_required.
	reportedMu sync.Mutex
	reported   map[string]struct{}
}

// KerberosOption configures a KerberosAuthenticator.
type KerberosOption func(*KerberosAuthenticator)

// RequirePAC names the realms whose tickets must carry a PAC (config key
// require_pac_realms); a ticket from one of them without a PAC is refused.
// Realm names are matched without regard to case, so a spelling slip cannot
// leave the requirement off.
//
// An Active Directory KDC names the account it authenticated in the PAC, and
// AuthenticateRequest refuses a ticket whose client name differs from it. That
// check needs a PAC to look at, and a requester can ask such a KDC to leave the
// PAC out, so every realm served by Active Directory belongs in this list. A
// realm whose KDC issues no PAC (MIT, Heimdal) must stay out of it.
func RequirePAC(realms []string) KerberosOption {
	return func(k *KerberosAuthenticator) {
		k.requirePAC = append(k.requirePAC, realms...)
	}
}

// libraryLog forwards the Kerberos library's diagnostics to slog at Debug. The
// library must be given a logger: it reports authorization data it cannot
// decode through the configured one, and calling a nil logger panics.
type libraryLog struct{}

func (libraryLog) Write(p []byte) (int, error) {
	slog.Debug("auth.kerberos.library", "message", truncateForLog(strings.TrimSpace(string(p))))
	return len(p), nil
}

// AuthenticatedUser is the identity produced by an Authenticator. Username and
// Realm together form the Username@Realm principal used for the cert KeyID,
// audit logs, and per-principal rate limiting. Groups carries any
// identity-provider-asserted group memberships (only set by the OIDC
// authenticator; nil for Kerberos, whose membership is resolved from config /
// LDAP). Method records which authenticator produced this identity
// ("kerberos" | "oidc") for audit logging.
type AuthenticatedUser struct {
	Username string
	Realm    string
	Groups   []string
	Method   string
}

func NewKerberosAuthenticator(keytabPath string, servicePrincipal string, opts ...KerberosOption) (*KerberosAuthenticator, error) {
	if err := checkKeytabPermissions(keytabPath); err != nil {
		return nil, err
	}

	kt, err := keytab.Load(keytabPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load keytab from %s: %w", keytabPath, err)
	}

	// service_principal selects WHICH keytab entry decrypts incoming service
	// tickets. gokrb5 exposes two look-alike options: SName is read only by its
	// client-side authenticator (which ticket to request), while VerifyAPREQ
	// consults KeytabPrincipal; with neither set it looks up the SPN named
	// inside the client's ticket — i.e. whatever name the client connected to.
	// Passing SName here (as an earlier version did) therefore silently left
	// the setting without effect. KeytabPrincipal makes it mean what the
	// config says: clients may reach us as HTTP/host1.example.com while the
	// keytab was exported for HTTP/service.example.com, and — as long as the
	// KDC issues both SPNs with the same key (one AD account) — tickets still
	// decrypt. An "@REALM" suffix is accepted and ignored for the lookup (the
	// ticket's own realm is what the keytab entry must carry).
	settings := []func(*service.Settings){service.Logger(log.New(libraryLog{}, "", 0))}
	if servicePrincipal != "" {
		logging.Debug("Configuring Kerberos authenticator to decrypt tickets with keytab entry: %s", servicePrincipal)
		settings = append(settings, service.KeytabPrincipal(servicePrincipal))
	} else {
		logging.Debug("Configuring Kerberos authenticator to decrypt tickets with the keytab entry named in each ticket")
	}

	k := &KerberosAuthenticator{
		keytab:   kt,
		spnego:   spnego.SPNEGOService(kt, settings...),
		settings: service.NewSettings(kt, settings...),
		reported: make(map[string]struct{}),
	}
	for _, opt := range opts {
		opt(k)
	}
	if len(k.requirePAC) > 0 {
		slog.Info("auth.kerberos.pac_required", "realms", k.requirePAC)
	}
	return k, nil
}

func (k *KerberosAuthenticator) AuthenticateRequest(r *http.Request) (*AuthenticatedUser, error) {
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		return nil, ErrNoAuthorizationHeader
	}

	token, ok := strings.CutPrefix(authHeader, "Negotiate ")
	if !ok {
		return nil, fmt.Errorf("authorization header must use Negotiate scheme")
	}
	spnegoToken, err := base64.StdEncoding.DecodeString(token)
	if err != nil {
		return nil, fmt.Errorf("failed to decode SPNEGO token: %w", err)
	}

	// Never log the token bytes themselves — even at DEBUG, even truncated,
	// the GSS-API wrapper plus AP-REQ contains principal, service, and a
	// replayable authenticator within the clock-skew window.
	logging.Debug("Kerberos authentication attempted (keytab entries=%d, token_len=%d)", len(k.keytab.Entries), len(spnegoToken))

	apReq, creds, err := k.verifyToken(spnegoToken, r.RemoteAddr)
	if err != nil {
		return nil, err
	}

	// The identity must come from the ticket, never from the authenticator.
	// The ticket is encrypted under the service key and so was issued by the
	// KDC; the authenticator is built and encrypted by the client itself (with
	// the ticket's session key), so every field in it is client-chosen. gokrb5's
	// VerifyAPREQ cross-checks only the authenticator's cname against the
	// ticket's and never its crealm, and the credentials it returns are built
	// from the authenticator — a client holding any valid ticket could therefore
	// pick its own realm and steer members: matching, LDAP routing, strip_realms,
	// self_principal.realms, the cert KeyID and the rate-limit key.
	ticket := apReq.Ticket.DecryptedEncPart
	if apReq.Authenticator.CRealm != ticket.CRealm {
		slog.Warn("auth.kerberos.realm_mismatch",
			"ticket_realm", truncateForLog(ticket.CRealm),
			"authenticator_realm", truncateForLog(apReq.Authenticator.CRealm),
			"remote_addr", r.RemoteAddr)
		return nil, errors.New("AP-REQ verification failed: authenticator realm does not match ticket realm")
	}

	// Only a one-part name of the ordinary principal type is a login. The name
	// becomes one string that is matched against members:, looked up in LDAP and
	// issued as a principal, so a multi-part name (a service such as
	// host/web1.example.com, or an instance such as alice/admin) and a one-part
	// name that happens to contain "/" would read the same. An enterprise name
	// (user@domain) is an alias the requester picks, not an account name.
	cname := ticket.CName
	if cname.NameType != nametype.KRB_NT_PRINCIPAL || len(cname.NameString) != 1 || cname.NameString[0] == "" {
		slog.Warn("auth.kerberos.name_refused",
			"name", truncateForLog(cname.PrincipalNameString()),
			"name_type", cname.NameType,
			"name_parts", len(cname.NameString),
			"realm", truncateForLog(ticket.CRealm),
			"remote_addr", r.RemoteAddr)
		return nil, errClientNameRefused
	}

	// Require a non-empty realm. Falling back to an empty realm silently
	// produces a "user@" key string that won't match any group in config.yaml
	// and would just deny access without a clear reason — fail loudly here
	// so the cause is in the auth log.
	username := cname.NameString[0]
	realm := ticket.CRealm
	if realm == "" {
		return nil, fmt.Errorf("kerberos credential has no realm")
	}

	if err := k.checkPAC(creds, username, realm, r.RemoteAddr); err != nil {
		return nil, err
	}

	slog.Info("auth.success", "principal", username+"@"+realm, "method", "kerberos", "remote_addr", r.RemoteAddr)

	return &AuthenticatedUser{
		Username: username,
		Realm:    realm,
		Method:   "kerberos",
	}, nil
}

// verifyToken parses a SPNEGO token and verifies the AP-REQ inside it. Every
// call into the Kerberos library on the request path is made from here, under
// one recover: the library indexes and slices what it is given in several
// places without checking a length first, and the ticket is parsed before the
// caller is authenticated. A panic becomes an ordinary refusal with one log
// line, so a crafted token costs its sender a 401 and nothing more.
func (k *KerberosAuthenticator) verifyToken(token []byte, remoteAddr string) (apReq *messages.APReq, creds *credentials.Credentials, err error) {
	defer func() {
		if p := recover(); p != nil {
			slog.Warn("auth.kerberos.parser_panic",
				"panic", truncateForLog(fmt.Sprint(p)),
				"token_len", len(token),
				"remote_addr", remoteAddr)
			apReq, creds, err = nil, nil, errKerberosLibraryPanic
		}
	}()

	apReq, err = parseSPNEGOAPReq(token)
	if err != nil {
		return nil, nil, err
	}

	// The ticket's service name is sent in the clear beside the encrypted part, so
	// any client holding a valid ticket can blank it. gokrb5 then indexes
	// SName.NameString[0] without a length check (APReq.DecryptAuthenticator) and
	// panics; refuse before it gets that far.
	if len(apReq.Ticket.SName.NameString) == 0 {
		return nil, nil, errors.New("AP-REQ ticket has an empty service name")
	}

	// Both encrypted parts are the sender's bytes: the ticket needs no key at
	// all to submit, the authenticator only a valid ticket.
	if len(apReq.Ticket.EncPart.Cipher) < minCiphertextLen || len(apReq.EncryptedAuthenticator.Cipher) < minCiphertextLen {
		return nil, nil, errShortCiphertext
	}

	valid, creds, err := service.VerifyAPREQ(apReq, k.settings)
	if err != nil {
		return nil, nil, fmt.Errorf("AP-REQ verification failed: %w", err)
	}
	if !valid || creds == nil {
		// VerifyAPREQ returns (false, _, nil) on legitimate rejections such
		// as replay-cache hits or expired authenticators — wrapping a nil
		// err with %w renders as "<nil>" and obscures the cause.
		return nil, nil, errors.New("AP-REQ verification failed: token rejected")
	}
	return apReq, creds, nil
}

// checkPAC holds the ticket's client name against its PAC.
//
// A ticket is issued by the KDC, but in Active Directory its client name is the
// name the requester asked for, resolved through more than one attribute: a
// user whose userPrincipalName is root@REALM, or a machine account named root$,
// is issued a ticket that says "root". The PAC in the same ticket names the
// account the KDC actually authenticated (its sAMAccountName), and gokrb5 has
// already verified the PAC's signature with the service key. So when a PAC is
// present the two names must agree, and a realm listed in require_pac_realms
// must present one.
func (k *KerberosAuthenticator) checkPAC(creds *credentials.Credentials, username, realm, remoteAddr string) error {
	required := slices.ContainsFunc(k.requirePAC, func(r string) bool { return strings.EqualFold(r, realm) })

	attr, hasPAC := creds.Attributes()[credentials.AttributeKeyADCredentials]
	if !hasPAC {
		if !required {
			return nil
		}
		slog.Warn("auth.kerberos.pac_missing",
			"name", truncateForLog(username),
			"realm", truncateForLog(realm),
			"remote_addr", remoteAddr)
		return errPACMissing
	}

	ad, ok := attr.(credentials.ADCredentials)
	if !ok || !equalFoldASCII(ad.EffectiveName, username) {
		slog.Warn("auth.kerberos.pac_name_mismatch",
			"name", truncateForLog(username),
			"pac_name", truncateForLog(ad.EffectiveName),
			"realm", truncateForLog(realm),
			"remote_addr", remoteAddr)
		return errPACNameMismatch
	}

	if !required && k.reportOnce(realm) {
		slog.Warn("auth.kerberos.pac_not_required",
			"realm", truncateForLog(realm),
			"detail", "this realm issues PACs but is not listed in require_pac_realms, so a ticket without one is accepted unchecked")
	}
	return nil
}

// reportOnce reports whether realm is being seen for the first time.
func (k *KerberosAuthenticator) reportOnce(realm string) bool {
	k.reportedMu.Lock()
	defer k.reportedMu.Unlock()
	if _, seen := k.reported[realm]; seen || len(k.reported) >= maxReportedRealms {
		return false
	}
	k.reported[realm] = struct{}{}
	return true
}

// equalFoldASCII reports whether a and b are equal when the case of ASCII
// letters is ignored. Active Directory matches account names without regard to
// case and puts the name as the requester typed it into the ticket, so "Alice"
// and "alice" are one account. Anything outside ASCII must match byte for
// byte: Unicode case folding would also equate look-alikes such as U+017F
// with "s", which the directory keeps apart.
func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// maxLoggedRealmBytes caps how much of a client-supplied realm string reaches
// the log: the field is attacker-controlled and can be hundreds of KB.
const maxLoggedRealmBytes = 256

// truncateForLog bounds s to maxLoggedRealmBytes, cutting on a rune boundary
// so the result stays valid UTF-8, and marks the cut.
func truncateForLog(s string) string {
	if len(s) <= maxLoggedRealmBytes {
		return s
	}
	cut := maxLoggedRealmBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "...(truncated)"
}

// parseSPNEGOAPReq decodes the bytes from an HTTP `Authorization: Negotiate`
// header and returns the embedded Kerberos AP-REQ.
//
// Standard Kerberos clients (MIT GSSAPI, Heimdal, curl --negotiate, browsers,
// requests-kerberos) send a wire-format SPNEGO token: a GSS-API
// InitialContextToken — `[APPLICATION 0] IMPLICIT SEQUENCE { mechOID,
// NegTokenInit }` per RFC 2743 / RFC 4178 — whose inner mechToken is itself a
// GSS-API KRB5 mech token wrapping the AP-REQ. The naive
// `spnego.UnmarshalNegToken` only accepts a bare `NegotiationToken` CHOICE,
// so it misreads the outer `[APPLICATION 0]` as a `[CONTEXT 0]` (both have
// tag number 0; only the class differs) and then fails to parse the SPNEGO
// OID as a NegTokenInit SEQUENCE. Use `spnego.SPNEGOToken.Unmarshal` and
// `spnego.KRB5Token.Unmarshal` which strip both wrappers.
func parseSPNEGOAPReq(token []byte) (*messages.APReq, error) {
	var st spnego.SPNEGOToken
	if err := st.Unmarshal(token); err != nil {
		return nil, fmt.Errorf("failed to parse SPNEGO token: %w", err)
	}
	if !st.Init {
		return nil, errNotNegTokenInit
	}
	if len(st.NegTokenInit.MechTokenBytes) == 0 {
		return nil, fmt.Errorf("no mechanism token in SPNEGO")
	}

	var kt spnego.KRB5Token
	if err := kt.Unmarshal(st.NegTokenInit.MechTokenBytes); err != nil {
		return nil, fmt.Errorf("failed to unmarshal Kerberos mech token: %w", err)
	}
	if !kt.IsAPReq() {
		return nil, fmt.Errorf("mech token is not a Kerberos AP-REQ")
	}
	return &kt.APReq, nil
}

// checkKeytabPermissions refuses to proceed if the keytab file is readable by
// anyone other than the owner. A world-or-group-readable keytab hands the
// service's Kerberos key to any local user, enabling token forgery.
func checkKeytabPermissions(keytabPath string) error {
	return CheckSecretFilePerms(keytabPath, "keytab")
}
