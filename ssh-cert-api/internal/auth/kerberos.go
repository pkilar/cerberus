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
	"log/slog"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/pkilar/cerberus/logging"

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

type Authenticator interface {
	AuthenticateRequest(r *http.Request) (*AuthenticatedUser, error)
}

var _ Authenticator = (*KerberosAuthenticator)(nil)

type KerberosAuthenticator struct {
	keytab   *keytab.Keytab
	spnego   *spnego.SPNEGO
	settings *service.Settings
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

func NewKerberosAuthenticator(keytabPath string, servicePrincipal string) (*KerberosAuthenticator, error) {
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
	var settings *service.Settings
	var spnegoService *spnego.SPNEGO

	if servicePrincipal != "" {
		logging.Debug("Configuring Kerberos authenticator to decrypt tickets with keytab entry: %s", servicePrincipal)
		settings = service.NewSettings(kt, service.KeytabPrincipal(servicePrincipal))
		spnegoService = spnego.SPNEGOService(kt, service.KeytabPrincipal(servicePrincipal))
	} else {
		logging.Debug("Configuring Kerberos authenticator to decrypt tickets with the keytab entry named in each ticket")
		settings = service.NewSettings(kt)
		spnegoService = spnego.SPNEGOService(kt)
	}

	return &KerberosAuthenticator{
		keytab:   kt,
		spnego:   spnegoService,
		settings: settings,
	}, nil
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

	apReq, err := parseSPNEGOAPReq(spnegoToken)
	if err != nil {
		return nil, err
	}

	// The ticket's service name is sent in the clear beside the encrypted part, so
	// any client holding a valid ticket can blank it. gokrb5 then indexes
	// SName.NameString[0] without a length check (APReq.DecryptAuthenticator) and
	// panics; refuse before it gets that far.
	if len(apReq.Ticket.SName.NameString) == 0 {
		return nil, errors.New("AP-REQ ticket has an empty service name")
	}

	valid, _, err := service.VerifyAPREQ(apReq, k.settings)
	if err != nil {
		return nil, fmt.Errorf("AP-REQ verification failed: %w", err)
	}
	if !valid {
		// VerifyAPREQ returns (false, _, nil) on legitimate rejections such
		// as replay-cache hits or expired authenticators — wrapping a nil
		// err with %w renders as "<nil>" and obscures the cause.
		return nil, errors.New("AP-REQ verification failed: token rejected")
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

	// Require a non-empty realm. Falling back to an empty realm silently
	// produces a "user@" key string that won't match any group in config.yaml
	// and would just deny access without a clear reason — fail loudly here
	// so the cause is in the auth log.
	username := ticket.CName.PrincipalNameString()
	realm := ticket.CRealm
	if realm == "" {
		return nil, fmt.Errorf("kerberos credential has no realm")
	}

	slog.Info("auth.success", "principal", username+"@"+realm, "method", "kerberos", "remote_addr", r.RemoteAddr)

	return &AuthenticatedUser{
		Username: username,
		Realm:    realm,
		Method:   "kerberos",
	}, nil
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
