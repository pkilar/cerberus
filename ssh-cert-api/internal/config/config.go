// Package config loads and validates the YAML configuration at startup.
// A running service never reloads config; the struct is effectively
// immutable after LoadConfig returns.
package config

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/pkilar/cerberus/messages"

	"gopkg.in/yaml.v3"
)

// Config is the top-level structure for the entire config.yaml file.
type Config struct {
	Groups     map[string]Group `yaml:"groups"`
	KeytabPath string           `yaml:"keytab_path"`
	// ServicePrincipal names the keytab entry used to decrypt incoming service
	// tickets (e.g. "HTTP/cerberus.example.com", optionally "@REALM"). Empty
	// means "the SPN named in each client's ticket", which is right when the
	// keytab holds that SPN. Set it when clients reach the service under a
	// different name than the keytab entry (CNAME, load balancer, host FQDN)
	// and the KDC issues both SPNs with the same key.
	ServicePrincipal       string        `yaml:"service_principal"`
	Listen                 string        `yaml:"listen"`
	TlsCert                string        `yaml:"tls_cert"`
	TlsKey                 string        `yaml:"tls_key"`
	EnclaveMetricsInterval time.Duration `yaml:"enclave_metrics_interval"`
	LDAP                   []LDAPBackend `yaml:"ldap"`

	// StripRealms lists Kerberos realms whose @REALM suffix is removed from an
	// authenticated principal before it is matched against static `members:`.
	// This lets operators enumerate members by bare short name (alice) instead
	// of alice@EXAMPLE.COM for the listed realms. Only principals whose realm
	// appears here are stripped; identities in unlisted realms keep their full
	// user@REALM form, so two realms never collapse onto the same members key
	// unless the operator explicitly lists both. Matching is case-sensitive
	// (Kerberos realms are conventionally uppercase). Empty disables stripping
	// entirely, preserving exact user@REALM matching. Realm routing for
	// LDAP-backed groups is unaffected — the resolver always sees the full
	// user@REALM string.
	StripRealms []string `yaml:"strip_realms"`

	// RequirePACRealms lists the Kerberos realms whose tickets must carry a PAC:
	// every realm served by Active Directory. A ticket from a listed realm with
	// no PAC is refused. The API always refuses a ticket whose client name
	// differs from the account its PAC names, but a requester can ask an Active
	// Directory KDC to leave the PAC out, and without this list such a ticket
	// passes unchecked. Matching ignores case. Leave a realm out if its KDC
	// issues no PAC (MIT, Heimdal): its tickets would all be refused.
	RequirePACRealms []string `yaml:"require_pac_realms"`

	// SelfPrincipal enables self-service certificates for a user's own identity
	// (the short uid of the authenticated Kerberos principal). Disabled unless
	// Enabled is true. See SelfPrincipalConfig.
	SelfPrincipal SelfPrincipalConfig `yaml:"self_principal"`

	// OAuth enables OIDC bearer-token authentication as a second method
	// alongside Kerberos/SPNEGO. Disabled unless Enabled is true; when disabled
	// the service behaves exactly as it did before OIDC support existed. See
	// OAuthConfig.
	OAuth OAuthConfig `yaml:"oauth"`

	// ObservabilityHTTP optionally serves /health and /metrics on a second,
	// plain-HTTP listener alongside the primary HTTPS one. Disabled unless
	// Enabled is true. See ObservabilityHTTPConfig.
	ObservabilityHTTP ObservabilityHTTPConfig `yaml:"observability_http"`
}

// ObservabilityHTTPConfig controls an optional plain-HTTP listener that serves
// /health and /metrics only. It exists for load balancers and Prometheus
// scrapers that cannot present the CA's TLS trust, and it is deliberately
// narrow:
//
//   - Only /health and /metrics are routed. /sign and /policy are absent from
//     this listener's mux entirely, so a Kerberos ticket or an OIDC bearer
//     token can never be submitted over cleartext by aiming a client at this
//     port.
//   - Bind defaults to 127.0.0.1 rather than all interfaces. /metrics is
//     unauthenticated by design and leaks request volumes and timing, so
//     reaching it from another host is an explicit operator decision; any
//     non-loopback Bind raises WarnObservabilityHTTPExposed at startup.
//   - Port defaults to 9109 and must differ from the port in Listen.
//
// Both endpoints stay available on the HTTPS listener regardless. This adds a
// second route to them; it does not move them.
type ObservabilityHTTPConfig struct {
	Enabled bool   `yaml:"enabled"`
	Bind    string `yaml:"bind"`
	Port    int    `yaml:"port"`
}

// Addr renders the listener address for net.Listen. Only meaningful when
// Enabled; LoadConfig fills Bind and Port via applyDefaults first. An empty
// Bind yields ":port", which net.Listen reads as all interfaces — the same
// case Warnings flags.
func (o ObservabilityHTTPConfig) Addr() string {
	return net.JoinHostPort(o.Bind, strconv.Itoa(o.Port))
}

// SelfPrincipalConfig controls the self-service issuance path: an authenticated
// user may obtain a certificate for their own short uid (jsmith@FOO.COM ->
// "jsmith") without being enumerated in any group. It is opt-in and constrained
// so it stays safe:
//   - Realms is an allowlist: only callers whose Kerberos realm is listed may
//     self-issue. This blocks the cross-realm collision where jsmith@FOO.COM and
//     jsmith@BAR.COM would both collapse onto local account "jsmith".
//   - Deny lists short uids that may never be self-issued. There is no
//     hardcoded floor: self_principal is the intended replacement for static
//     root SSH keys, so "root" is self-issuable like any other uid unless an
//     operator explicitly adds it to Deny.
//   - CertificateRules supplies the validity/permissions/extensions for the
//     issued cert; its AllowedPrincipals is ignored (the principal is the uid).
//
// The issued cert only opens accounts sshd authorizes for that principal
// (default: the account named after the uid, or an AuthorizedPrincipalsFile
// mapping), so the server remains the final gate.
type SelfPrincipalConfig struct {
	Enabled          bool             `yaml:"enabled"`
	Realms           []string         `yaml:"realms"`
	Deny             []string         `yaml:"deny"`
	CertificateRules CertificateRules `yaml:"certificate_rules"`
}

// OAuthConfig enables OIDC bearer-token authentication as a second method
// alongside Kerberos/SPNEGO. It is opt-in (Enabled) and, when off, the service
// behaves exactly as it did before OIDC support existed. When on, a request may
// present `Authorization: Bearer <JWT>`; the token is validated offline against
// the issuer's JWKS (signature, iss, aud, exp/nbf/iat with Leeway) and mapped to
// an identity and a set of groups:
//   - UsernameClaim selects the claim used as the short uid; together with Realm
//     it forms the Username@Realm identity used for the cert KeyID, audit logs,
//     and per-principal rate limiting — exactly parallel to a Kerberos principal.
//   - GroupsClaim selects the claim (a JSON array of strings) whose values are
//     matched against per-group `oidc_groups:` bindings for authorization —
//     parallel to LDAP `ldap_groups:`. The groups claim never influences the
//     cert identity.
//   - Realm is a synthetic label (e.g. "OIDC"); it must not collide with a
//     Kerberos/LDAP realm or a strip_realms entry, or OIDC identities would be
//     misrouted to LDAP or have their realm stripped (surfaced as a warning).
//   - Algorithms restricts the accepted JWS signing algorithms to an asymmetric
//     allowlist; `none` and any HMAC (HS*) algorithm are rejected at config load
//     and again at verification time, defeating algorithm-confusion attacks.
type OAuthConfig struct {
	Enabled       bool          `yaml:"enabled"`
	Issuer        string        `yaml:"issuer"`
	Audiences     []string      `yaml:"audiences"`
	UsernameClaim string        `yaml:"username_claim"`
	GroupsClaim   string        `yaml:"groups_claim"`
	Realm         string        `yaml:"realm"`
	Algorithms    []string      `yaml:"algorithms"`
	Leeway        time.Duration `yaml:"leeway"`
	HTTPTimeout   time.Duration `yaml:"http_timeout"`
}

// Group defines a set of members and the certificate rules that apply to them.
// Membership has exactly one source: static `members:`, LDAP `ldap_groups:`, or
// OIDC `oidc_groups:` — never more than one. Enforced by Validate, so operators
// wanting hybrid behavior must split into separate groups (the
// first-alphabetical rule still applies across them).
//
// LDAPBackend names the LDAP backend whose directory the ldap_groups DNs belong
// to. Omitted, it means the only configured backend; with two or more backends it
// is required (see Config.EffectiveLDAPBackend). Its JSON tag is omitempty so a
// config that does not use it keeps the PolicyFingerprint it had before the field
// existed.
type Group struct {
	Members          []string         `yaml:"members"`
	LDAPGroups       []string         `yaml:"ldap_groups"`
	LDAPBackend      string           `yaml:"ldap_backend" json:",omitempty"`
	OIDCGroups       []string         `yaml:"oidc_groups"`
	CertificateRules CertificateRules `yaml:"certificate_rules"`
}

// LDAP bind methods. simple uses dn+password_file; gssapi reuses the API's
// keytab via gokrb5; anonymous binds with no credentials.
const (
	LDAPBindSimple    = "simple"
	LDAPBindGSSAPI    = "gssapi"
	LDAPBindAnonymous = "anonymous"
)

// LDAP TLS modes for the SRV discovery path. The url path selects TLS from the
// url scheme instead (ldaps:// vs ldap://).
const (
	LDAPTLSModeLDAPS    = "ldaps"
	LDAPTLSModeStartTLS = "starttls"
	LDAPTLSModeNone     = "none"
)

// LDAPBackend describes one directory service the authorizer can consult.
// Each backend declares the Kerberos realms it serves; a user authenticating
// from REALM-A is routed to whichever backend's realms include REALM-A. A
// realm may appear in at most one backend (overlap is a config error).
type LDAPBackend struct {
	Name                string        `yaml:"name"`
	Realms              []string      `yaml:"realms"`
	URL                 string        `yaml:"url"`      // one-of with SRV
	SRV                 *LDAPSRV      `yaml:"srv"`      // one-of with URL
	TLSMode             string        `yaml:"tls_mode"` // SRV path only: ldaps | starttls | none
	Bind                LDAPBind      `yaml:"bind"`
	UserBaseDN          string        `yaml:"user_base_dn"`
	UserFilter          string        `yaml:"user_filter"`
	GroupMembershipAttr string        `yaml:"group_membership_attr"`
	TLS                 LDAPTLS       `yaml:"tls"`
	Timeout             time.Duration `yaml:"timeout"`
	CacheTTL            time.Duration `yaml:"cache_ttl"`
}

// LDAPSRV configures RFC 2782 DNS SRV discovery for a backend. The queried
// record name is "_<Service>._<Proto>.<Domain>". Discovered targets carry
// their own host+port; TLSMode on the parent LDAPBackend selects encryption.
type LDAPSRV struct {
	Domain   string        `yaml:"domain"`    // required, e.g. corp.example.com or dc._msdcs.corp.example.com
	Service  string        `yaml:"service"`   // default "ldap"
	Proto    string        `yaml:"proto"`     // default "tcp"
	CacheTTL time.Duration `yaml:"cache_ttl"` // SRV-record cache; default 30s, hard cap ldapCacheTTLMax (10m)

	// AllowedTargetDomains lists the domains an SRV target host may sit under.
	// Empty means Domain itself: a target is only trusted when it is Domain or a
	// subdomain of it. DNS chooses SRV targets and the TLS server name follows
	// the target, so without this bound whoever can spoof the SRV answer picks
	// the identity the directory connection is verified against. Set it only
	// when the directory hosts live in a different domain than the SRV record;
	// when set it replaces Domain rather than adding to it.
	AllowedTargetDomains []string `yaml:"allowed_target_domains"`
}

// LDAPBind describes how the API authenticates to the directory. For
// method=simple the DN and password_file are required; for gssapi the keytab
// already configured on the API is reused and ClientPrincipal selects the
// initiator identity within it; for anonymous no credentials are sent.
type LDAPBind struct {
	Method          string `yaml:"method"`
	DN              string `yaml:"dn"`
	PasswordFile    string `yaml:"password_file"`
	ClientPrincipal string `yaml:"client_principal"`
	Krb5ConfPath    string `yaml:"krb5_conf_path"`
}

// LDAPTLS configures TLS for ldaps:// dials. InsecureSkipVerify is honored
// but emits a startup warning; production deployments should always pin a CA.
type LDAPTLS struct {
	CAFile             string `yaml:"ca_file"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify"`
}

// ldapCacheTTLMax caps the cache TTL hard, bounding the worst-case window
// during which an LDAP-removed user could still be authorized. Operators who
// want a longer window can re-issue certs less frequently instead.
const ldapCacheTTLMax = 10 * time.Minute

// ldapTimeoutMax bounds the per-query timeout. A pathological value here can
// stall the entire /sign hot path through the enclave's 32-concurrent cap.
const ldapTimeoutMax = 30 * time.Second

// oauthLeewayMax bounds the clock-skew tolerance applied to a token's
// exp/nbf/iat. A large leeway widens the window in which an expired or
// not-yet-valid token is accepted, so cap it hard.
const oauthLeewayMax = 5 * time.Minute

// oauthHTTPTimeoutMax bounds the HTTP timeout for issuer discovery and JWKS
// fetches. Discovery is a startup call and JWKS fetches happen off the hot
// path (cached), but a pathological value should still be rejected.
const oauthHTTPTimeoutMax = 30 * time.Second

// CertificateRules specifies the parameters for a signed SSH certificate.
//
// AllowedPrincipals entries are plain names or single-pair mappings
// (`root: global-root`); see PrincipalRule. Casbin policy is on the requested
// name, the certificate carries the issued name.
// LoginAsIssuedExtension is the certificate extension the API adds when a group
// sets login_as_issued. It is a flag extension carrying no value: sshd ignores
// extensions it does not know, and only the cssh client reads this one, as a
// signal that the certificate's single principal is the account to log into.
// The name is fixed and namespaced per PROTOCOL.certkeys §4 so it can never
// collide with an extension OpenSSH may define later, and it is reserved —
// config.Validate refuses a group that sets it through static_attributes.
const LoginAsIssuedExtension = "login-as-principal@cerberus"

type CertificateRules struct {
	Validity          string            `yaml:"validity"`
	AllowedPrincipals PrincipalRules    `yaml:"allowed_principals"`
	Permissions       map[string]string `yaml:"permissions"`
	StaticAttributes  map[string]string `yaml:"static_attributes"`
	CriticalOptions   map[string]string `yaml:"critical_options"`

	// LoginAsIssued adds LoginAsIssuedExtension to this group's certificates,
	// telling the cssh client to log in as the certificate's principal instead
	// of the name the user typed. It exists for groups whose allowed_principals
	// turn a mode name into a real account: `root-ro: $self` issues the caller's
	// own uid, and the session should land on that account rather than on a
	// non-existent "root-ro". The client applies it only to a single-principal
	// certificate, since several principals leave no one account to choose, and
	// it announces the switch. sshd never reads the extension.
	LoginAsIssued bool `yaml:"login_as_issued"`
}

// flagOnlyExtensions are SSH cert extensions and critical options whose
// presence enables the feature and whose data field must be a zero-length
// string per OpenSSH's PROTOCOL.certkeys. Any non-empty value gets serialized
// as "extra data" by the SSH wire format, and sshd rejects the certificate at
// connect time with errors like:
//
//	error: Certificate option "permit-pty" corrupt (extra data)
//	error: Invalid certificate options
//
// Catching this at config load turns a silent per-connection failure (hours
// or days after a deploy, often only visible to the user trying to ssh in)
// into a loud startup failure with a pointer to the offending group and key.
var flagOnlyExtensions = map[string]struct{}{
	"permit-X11-forwarding":   {},
	"permit-agent-forwarding": {},
	"permit-port-forwarding":  {},
	"permit-pty":              {},
	"permit-user-rc":          {},
	"no-touch-required":       {},
	"verify-required":         {},
}

// LoadConfig reads the YAML file from the given path and unmarshals it.
func LoadConfig(path string) (*Config, error) {
	// #nosec G304 -- path comes from the CONFIG_PATH env var set by the
	// operator (or a packaged systemd unit), not from untrusted input.
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file at %s: %w", path, err)
	}

	cfg, err := decodeStrict(data)
	if err != nil {
		return nil, err
	}

	// Fill in defaults before validating; Validate is read-only so callers
	// who construct a Config directly (tests) can rely on it not mutating.
	cfg.applyDefaults()

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("configuration validation failed: %w", err)
	}

	return &cfg, nil
}

// decodeStrict parses exactly one YAML document with unknown keys refused.
// yaml.Unmarshal drops keys it does not recognise, so a typo in a security
// setting (`critical_option:`, `deny_list:`) would load cleanly and silently
// remove the restriction it was meant to carry. Duplicate keys are rejected by
// the decoder itself. An empty file and a second document are refused: the
// first because it is never a deliberate configuration, the second because
// everything after the first document would otherwise be ignored unseen.
func decodeStrict(data []byte) (Config, error) {
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return Config{}, errors.New("config file is empty: it holds no YAML document")
		}
		return Config{}, fmt.Errorf("failed to parse YAML config: %w", err)
	}
	var extra yaml.Node
	switch err := dec.Decode(&extra); {
	case errors.Is(err, io.EOF):
	case err != nil:
		return Config{}, fmt.Errorf("failed to parse YAML config after the first document: %w", err)
	default:
		return Config{}, errors.New("config file holds multiple YAML documents; only the first would be read, so the rest is refused")
	}
	return cfg, nil
}

// EffectiveLDAPBackend returns the name of the LDAP backend whose directory
// answers for the group's ldap_groups, or "" for a group with no ldap_groups.
// An explicit ldap_backend wins and must name a configured backend; without one
// the single configured backend is implied, and two or more are an error rather
// than a guess: a DN carries no directory identity, so the same DN served by two
// backends (a dev directory cloned from prod) would otherwise bind a user of
// one directory to a group meant for the other. It never writes the result back
// into the Config, so Validate stays read-only.
func (c *Config) EffectiveLDAPBackend(groupName string) (string, error) {
	g, ok := c.Groups[groupName]
	if !ok || len(g.LDAPGroups) == 0 {
		return "", nil
	}
	names := make([]string, len(c.LDAP))
	for i, b := range c.LDAP {
		names[i] = b.Name
	}
	switch {
	case g.LDAPBackend != "":
		if !slices.Contains(names, g.LDAPBackend) {
			return "", fmt.Errorf("group '%s': unknown ldap_backend %q (configured backends: %s)",
				groupName, g.LDAPBackend, strings.Join(names, ", "))
		}
		return g.LDAPBackend, nil
	case len(names) == 0:
		return "", fmt.Errorf("group '%s' references ldap_groups but no ldap: backends are configured", groupName)
	case len(names) == 1:
		return names[0], nil
	default:
		return "", fmt.Errorf("group '%s' uses ldap_groups with %d ldap backends configured (%s); "+
			"set ldap_backend to the backend whose directory these groups come from",
			groupName, len(names), strings.Join(names, ", "))
	}
}

// applyDefaults sets fields that have a sensible fallback when omitted from
// the YAML. Defaults are operational (Listen address, TLS file paths); fields
// that must be supplied (keytab path, groups) are not defaulted.
func (c *Config) applyDefaults() {
	if c.Listen == "" {
		c.Listen = ":8443"
	}
	if c.TlsCert == "" {
		c.TlsCert = "cert.pem"
	}
	if c.TlsKey == "" {
		c.TlsKey = "key.pem"
	}
	// Env override takes precedence over YAML so operators can re-tune the
	// poller without redeploying config. Invalid values silently fall back to
	// the YAML/zero value, matching the rate-limit override pattern in
	// ratelimit.go.
	if v := os.Getenv("ENCLAVE_METRICS_INTERVAL"); v != "" {
		if parsed, err := time.ParseDuration(v); err == nil && parsed > 0 {
			c.EnclaveMetricsInterval = parsed
		}
	}
	if c.EnclaveMetricsInterval == 0 {
		c.EnclaveMetricsInterval = 15 * time.Second
	}
	for i := range c.LDAP {
		b := &c.LDAP[i]
		if b.Timeout == 0 {
			b.Timeout = 5 * time.Second
		}
		if b.CacheTTL == 0 {
			b.CacheTTL = 60 * time.Second
		}
		if b.GroupMembershipAttr == "" {
			b.GroupMembershipAttr = "memberOf"
		}
		if b.Bind.Krb5ConfPath == "" && b.Bind.Method == LDAPBindGSSAPI {
			b.Bind.Krb5ConfPath = "/etc/krb5.conf"
		}
		if b.SRV != nil {
			if b.SRV.Service == "" {
				b.SRV.Service = "ldap"
			}
			if b.SRV.Proto == "" {
				b.SRV.Proto = "tcp"
			}
			if b.SRV.CacheTTL == 0 {
				b.SRV.CacheTTL = 30 * time.Second
			}
		}
	}
	if c.ObservabilityHTTP.Enabled {
		// Loopback by default: enabling the listener must not, on its own,
		// publish unauthenticated metrics to the network.
		if c.ObservabilityHTTP.Bind == "" {
			c.ObservabilityHTTP.Bind = "127.0.0.1"
		}
		if c.ObservabilityHTTP.Port == 0 {
			c.ObservabilityHTTP.Port = 9109
		}
	}
	if c.OAuth.Enabled {
		if c.OAuth.UsernameClaim == "" {
			c.OAuth.UsernameClaim = "sub"
		}
		if c.OAuth.GroupsClaim == "" {
			c.OAuth.GroupsClaim = "groups"
		}
		if len(c.OAuth.Algorithms) == 0 {
			c.OAuth.Algorithms = []string{"RS256"}
		}
		if c.OAuth.Leeway == 0 {
			c.OAuth.Leeway = 60 * time.Second
		}
		if c.OAuth.HTTPTimeout == 0 {
			c.OAuth.HTTPTimeout = 5 * time.Second
		}
	}
}

// Validate checks the configuration for logical errors. It does not mutate
// the receiver — call applyDefaults first if you want defaults filled in.
func (c *Config) Validate() error {
	if len(c.Groups) == 0 {
		return fmt.Errorf("no groups defined in the configuration")
	}

	if c.KeytabPath == "" {
		return fmt.Errorf("keytab_path must be specified in the configuration")
	}

	// EnclaveMetricsInterval == 0 is allowed here: applyDefaults fills it
	// before LoadConfig reaches Validate, and tests that bypass applyDefaults
	// have skipped this field deliberately. Reject only absurd values that
	// would produce VSOCK pressure or never-firing tickers.
	if c.EnclaveMetricsInterval < 0 {
		return fmt.Errorf("enclave_metrics_interval must not be negative, got %v", c.EnclaveMetricsInterval)
	}
	if c.EnclaveMetricsInterval > 0 && c.EnclaveMetricsInterval < time.Second {
		return fmt.Errorf("enclave_metrics_interval %v is too short; minimum is 1s", c.EnclaveMetricsInterval)
	}

	if err := validateListen(c.Listen); err != nil {
		return err
	}

	// LDAP blocks are validated before groups so we can reject groups that
	// reference ldap_groups without any backend, and detect overlapping
	// realm coverage early.
	if err := c.validateLDAP(); err != nil {
		return err
	}

	// A blank strip_realms entry would strip the empty realm — i.e. match every
	// principal that has no realm — which is both meaningless (auth rejects
	// realm-less credentials) and a footgun. Reject it as operator error.
	for i, realm := range c.StripRealms {
		if strings.TrimSpace(realm) == "" {
			return fmt.Errorf("strip_realms[%d] must not be empty or whitespace", i)
		}
	}

	// A require_pac_realms entry that is not exactly a realm name matches no
	// ticket, which leaves the requirement off for the realm the operator meant.
	for i, realm := range c.RequirePACRealms {
		if realm == "" || strings.Contains(realm, "@") || strings.ContainsFunc(realm, func(r rune) bool {
			return unicode.IsSpace(r) || unicode.IsControl(r)
		}) {
			return fmt.Errorf("require_pac_realms[%d] %q is not a realm name: write the bare realm (CORP.EXAMPLE.COM), "+
				"with no '@', whitespace or control characters", i, realm)
		}
	}

	if err := c.validateSelfPrincipal(); err != nil {
		return err
	}

	if err := c.validateOAuth(); err != nil {
		return err
	}
	if err := c.validateServicePrincipal(); err != nil {
		return err
	}

	if err := c.validateObservabilityHTTP(); err != nil {
		return err
	}

	for name, group := range c.Groups {
		// Group names become Casbin policy subjects and appear in logs; members
		// are compared byte-for-byte with the authenticated username. Neither is
		// trimmed anywhere, so a padded value is a different string that silently
		// never matches (or, for a comma, collides with another policy line).
		if err := ValidatePrincipalName(name); err != nil {
			return fmt.Errorf("group name %q: %w", name, err)
		}
		for i, m := range group.Members {
			if err := ValidatePrincipalName(m); err != nil {
				return fmt.Errorf("group '%s': members[%d]: %w", name, i, err)
			}
		}

		hasStatic := len(group.Members) > 0
		hasLDAP := len(group.LDAPGroups) > 0
		hasOIDC := len(group.OIDCGroups) > 0
		sources := 0
		for _, has := range []bool{hasStatic, hasLDAP, hasOIDC} {
			if has {
				sources++
			}
		}
		if sources == 0 {
			return fmt.Errorf("group '%s' has no members, ldap_groups, or oidc_groups", name)
		}
		if sources > 1 {
			return fmt.Errorf("group '%s': members, ldap_groups, and oidc_groups are mutually exclusive — split into separate groups", name)
		}
		if group.LDAPBackend != "" && !hasLDAP {
			return fmt.Errorf("group '%s': ldap_backend is set but the group has no ldap_groups", name)
		}
		if hasLDAP {
			if _, err := c.EffectiveLDAPBackend(name); err != nil {
				return err
			}
		}
		if hasOIDC && !c.OAuth.Enabled {
			return fmt.Errorf("group '%s' references oidc_groups but oauth is not enabled", name)
		}

		rules := group.CertificateRules
		if rules.Validity == "" {
			return fmt.Errorf("group '%s' has no validity period defined", name)
		}

		// Try parsing the duration to catch errors early.
		d, err := time.ParseDuration(rules.Validity)
		if err != nil {
			return fmt.Errorf("invalid validity duration for group '%s': %w", name, err)
		}
		// Reject zero/negative validity: a 0s value would produce a cert
		// "valid" only inside the signer's 300s clock-skew window; a negative
		// value would produce ValidBefore < ValidAfter which sshd refuses.
		// Catch the operator typo here rather than at the user's terminal.
		if d <= 0 {
			return fmt.Errorf("group '%s' validity %v must be positive", name, d)
		}
		// The enclave enforces the same cap; catching it here turns a silent
		// per-request rejection at runtime into a loud startup failure.
		if d > messages.MaxValidity {
			return fmt.Errorf("group '%s' validity %v exceeds maximum allowed %v", name, d, messages.MaxValidity)
		}

		if len(rules.AllowedPrincipals) == 0 {
			return fmt.Errorf("group '%s' has no allowed_principals", name)
		}
		if err := rules.AllowedPrincipals.validate(name); err != nil {
			return err
		}

		// A group that issues the caller's own uid leans on self_principal for
		// the realm allowlist and denylist that stop two realms' identical uids
		// collapsing onto one local account. Refuse at load rather than deny
		// every such request at runtime.
		if !c.SelfPrincipal.Enabled {
			if req, hasSelf := rules.AllowedPrincipals.FirstSelfTarget(); hasSelf {
				return fmt.Errorf("group '%s': allowed_principals maps '%s' to %s, but self_principal is not enabled; set self_principal.enabled: true and list the realms allowed to self-issue",
					name, req, SelfTarget)
			}
		}

		if err := validateExtensionNames(fmt.Sprintf("group '%s'", name), &rules); err != nil {
			return err
		}

		if err := validateFlagExtensions(name, "permissions", rules.Permissions); err != nil {
			return err
		}
		if err := validateFlagExtensions(name, "critical_options", rules.CriticalOptions); err != nil {
			return err
		}
	}
	return nil
}

// validateObservabilityHTTP checks the plain-HTTP observability listener. Only
// enforced when Enabled: a disabled block may hold a stale port an operator
// left behind, and that must not fail startup.
func (c *Config) validateObservabilityHTTP() error {
	o := &c.ObservabilityHTTP
	if !o.Enabled {
		return nil
	}
	// Port 0 is rejected for the same reason as in validateListen: an
	// ephemeral port cannot be scraped, routed to, or opened in a security
	// group. Reaching here with 0 means applyDefaults did not run, which only
	// happens for a Config built directly in a test.
	if o.Port < 1 || o.Port > 65535 {
		return fmt.Errorf("observability_http.port %d out of range 1..65535", o.Port)
	}
	// An IP literal, not a hostname: the bind address selects a local
	// interface, and accepting a name would defer a resolution failure to
	// bind time and make the loopback check in Warnings unreliable.
	if o.Bind != "" && net.ParseIP(o.Bind) == nil {
		return fmt.Errorf("observability_http.bind %q is not an IP address; use 127.0.0.1 or 0.0.0.0, not a hostname", o.Bind)
	}
	// Listen defaults to all interfaces, so an equal port always collides no
	// matter what Bind says. Catch it here rather than as an opaque "address
	// already in use" from whichever listener loses the race at startup.
	if _, mainPort, err := net.SplitHostPort(c.Listen); err == nil && mainPort == strconv.Itoa(o.Port) {
		return fmt.Errorf("observability_http.port %d collides with listen %q; the plain-HTTP listener needs its own port", o.Port, c.Listen)
	}
	return nil
}

// validateListen rejects malformed listen addresses at config-load time so
// they don't surface as opaque bind errors several seconds into startup.
// Accepts ":port" (all interfaces), "host:port", and "[ipv6]:port"; rejects
// host-only forms like "0.0.0.0" that net.Listen would refuse with "missing
// port in address". An empty string is accepted because applyDefaults fills
// it in before LoadConfig calls Validate; tests that construct Config
// directly inherit the same lenience.
func validateListen(addr string) error {
	if addr == "" {
		return nil
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen %q is not a valid host:port: %w", addr, err)
	}
	if port == "" {
		return fmt.Errorf("listen %q is missing a port", addr)
	}
	p, err := strconv.Atoi(port)
	if err != nil {
		return fmt.Errorf("listen %q has non-numeric port %q", addr, port)
	}
	// Port 0 is syntactically valid in Go ("pick an ephemeral port") but
	// disallowed in production config: operators need to know which port
	// to scrape, route to, and open in security groups. If you need
	// ephemeral ports for an integration test, construct Config{} directly
	// and skip Validate.
	if p == 0 {
		return fmt.Errorf("listen %q uses port 0; pick a fixed port so operators can locate the service", addr)
	}
	if p < 1 || p > 65535 {
		return fmt.Errorf("listen %q port %d out of range 1..65535", addr, p)
	}
	return nil
}

// validateLDAP checks each LDAP backend in isolation, then rejects realm
// overlap between backends. Per-backend rules are intentionally strict: a
// misconfigured directory service is operator error, not runtime degradation.
// Group-level coordination (members vs ldap_groups exclusivity, references to
// missing backends) is enforced separately in the Validate group loop.
func (c *Config) validateLDAP() error {
	realmToBackend := map[string]string{}
	names := map[string]struct{}{}
	for i := range c.LDAP {
		b := &c.LDAP[i]
		if b.Name == "" {
			return fmt.Errorf("ldap[%d]: name is required", i)
		}
		if _, dup := names[b.Name]; dup {
			return fmt.Errorf("ldap[%d]: duplicate backend name %q", i, b.Name)
		}
		names[b.Name] = struct{}{}

		if len(b.Realms) == 0 {
			return fmt.Errorf("ldap[%s]: realms must be non-empty", b.Name)
		}
		for _, r := range b.Realms {
			if strings.TrimSpace(r) == "" {
				return fmt.Errorf("ldap[%s]: realms must not contain empty or whitespace entries", b.Name)
			}
			if existing, dup := realmToBackend[r]; dup {
				return fmt.Errorf("ldap realm %q is claimed by both backends %q and %q", r, existing, b.Name)
			}
			realmToBackend[r] = b.Name
		}

		switch {
		case b.URL != "" && b.SRV != nil:
			return fmt.Errorf("ldap[%s]: set either url or srv, not both", b.Name)
		case b.URL == "" && b.SRV == nil:
			return fmt.Errorf("ldap[%s]: one of url or srv is required", b.Name)
		case b.URL != "":
			if err := validateLDAPURL(b.Name, b.URL); err != nil {
				return err
			}
			if b.TLSMode != "" {
				return fmt.Errorf("ldap[%s]: tls_mode is only valid with srv (the url scheme already selects TLS)", b.Name)
			}
		default: // b.SRV != nil
			if err := validateLDAPSRV(b); err != nil {
				return err
			}
		}
		if b.UserBaseDN == "" {
			return fmt.Errorf("ldap[%s]: user_base_dn is required", b.Name)
		}
		// user_filter must be exactly one %s substitution. strings.Count(...,
		// "%s") == 1 is insufficient: "(uid=%%s)" contains the substring "%s"
		// but fmt reads "%%" as a literal percent and drops the substitution,
		// leaving the escaped UID unused — a silently broken filter. Model
		// fmt's parsing by trial-formatting a sentinel and rejecting any
		// template fmt cannot fill cleanly. The ldap package's SafeUserFilter
		// (ldap.ValidFilterTemplate) applies the identical check at runtime;
		// this rejects it at startup. (Kept inline rather than calling the ldap
		// helper to avoid a config<->ldap import cycle — ldap imports config.)
		const filterProbe = "cerberusFilterProbe"
		if out := fmt.Sprintf(b.UserFilter, filterProbe); !strings.Contains(out, filterProbe) || strings.Contains(out, "%!") {
			return fmt.Errorf("ldap[%s]: user_filter must contain exactly one %%s placeholder and no other format directive, got %q", b.Name, b.UserFilter)
		}

		switch b.Bind.Method {
		case LDAPBindSimple:
			if b.Bind.DN == "" {
				return fmt.Errorf("ldap[%s]: simple bind requires dn", b.Name)
			}
			if b.Bind.PasswordFile == "" {
				return fmt.Errorf("ldap[%s]: simple bind requires password_file", b.Name)
			}
		case LDAPBindGSSAPI:
			if b.Bind.ClientPrincipal == "" {
				return fmt.Errorf("ldap[%s]: gssapi bind requires client_principal (username@REALM in the API's keytab)", b.Name)
			}
			if !strings.Contains(b.Bind.ClientPrincipal, "@") {
				return fmt.Errorf("ldap[%s]: gssapi client_principal %q must be in user@REALM form", b.Name, b.Bind.ClientPrincipal)
			}
		case LDAPBindAnonymous:
			// no extra fields
		default:
			return fmt.Errorf("ldap[%s]: unknown bind method %q (must be simple, gssapi, or anonymous)", b.Name, b.Bind.Method)
		}

		if b.CacheTTL < 0 {
			return fmt.Errorf("ldap[%s]: cache_ttl must not be negative, got %v", b.Name, b.CacheTTL)
		}
		if b.CacheTTL > ldapCacheTTLMax {
			return fmt.Errorf("ldap[%s]: cache_ttl %v exceeds maximum %v", b.Name, b.CacheTTL, ldapCacheTTLMax)
		}
		if b.Timeout < 0 {
			return fmt.Errorf("ldap[%s]: timeout must not be negative, got %v", b.Name, b.Timeout)
		}
		if b.Timeout > ldapTimeoutMax {
			return fmt.Errorf("ldap[%s]: timeout %v exceeds maximum %v", b.Name, b.Timeout, ldapTimeoutMax)
		}
	}
	return nil
}

// validateLDAPSRV checks an srv-discovery backend: a bare, whitespace-free
// domain (the resolver adds the _service._proto prefix), label-safe
// service/proto overrides, a bounded cache_ttl, and a required, known tls_mode.
func validateLDAPSRV(b *LDAPBackend) error {
	if strings.TrimSpace(b.SRV.Domain) == "" {
		return fmt.Errorf("ldap[%s]: srv.domain is required", b.Name)
	}
	if err := validateBareDomain(b.Name, "srv.domain", b.SRV.Domain); err != nil {
		return err
	}
	// With no allowed_target_domains, srv.domain is the bound every SRV target
	// must sit under, so it gets the same breadth rule as the list entries.
	if len(b.SRV.AllowedTargetDomains) == 0 {
		if err := requireMultiLabelDomain(b.Name, "srv.domain", b.SRV.Domain); err != nil {
			return fmt.Errorf("%w (it is the allowed target domain unless srv.allowed_target_domains is set)", err)
		}
	}
	for i, d := range b.SRV.AllowedTargetDomains {
		field := fmt.Sprintf("srv.allowed_target_domains[%d]", i)
		if strings.TrimSpace(d) == "" {
			return fmt.Errorf("ldap[%s]: %s must not be empty", b.Name, field)
		}
		if err := validateBareDomain(b.Name, field, d); err != nil {
			return err
		}
		if strings.Contains(d, "*") {
			return fmt.Errorf("ldap[%s]: %s %q must not contain a wildcard; a domain already covers its subdomains",
				b.Name, field, d)
		}
		if strings.HasPrefix(d, ".") {
			return fmt.Errorf("ldap[%s]: %s %q must not start with '.'; a domain already covers its subdomains",
				b.Name, field, d)
		}
		if err := requireMultiLabelDomain(b.Name, field, d); err != nil {
			return err
		}
	}
	if b.SRV.Service != "" && !isDNSLabel(b.SRV.Service) {
		return fmt.Errorf("ldap[%s]: srv.service %q must be a single DNS label", b.Name, b.SRV.Service)
	}
	if b.SRV.Proto != "" && !isDNSLabel(b.SRV.Proto) {
		return fmt.Errorf("ldap[%s]: srv.proto %q must be a single DNS label", b.Name, b.SRV.Proto)
	}
	if b.SRV.CacheTTL < 0 {
		return fmt.Errorf("ldap[%s]: srv.cache_ttl must not be negative, got %v", b.Name, b.SRV.CacheTTL)
	}
	if b.SRV.CacheTTL > ldapCacheTTLMax {
		return fmt.Errorf("ldap[%s]: srv.cache_ttl %v exceeds maximum %v", b.Name, b.SRV.CacheTTL, ldapCacheTTLMax)
	}
	switch b.TLSMode {
	case LDAPTLSModeLDAPS, LDAPTLSModeStartTLS, LDAPTLSModeNone:
		return nil
	case "":
		return fmt.Errorf("ldap[%s]: tls_mode is required with srv (one of ldaps, starttls, none)", b.Name)
	default:
		return fmt.Errorf("ldap[%s]: invalid tls_mode %q (must be ldaps, starttls, or none)", b.Name, b.TLSMode)
	}
}

// validateLDAPURL requires the url scheme to be exactly "ldap" or "ldaps" in
// lower case. url.Parse folds the scheme to lower case, so a parsed-scheme check
// alone would pass "LDAPS://" while any consumer that inspects the raw string
// (the old case-sensitive "ldaps://" prefix test) read it as plaintext. Pinning
// the spelling here keeps every layer agreed on whether TLS is in use.
func validateLDAPURL(backend, raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("ldap[%s]: invalid url %q: %w", backend, raw, err)
	}
	if (u.Scheme != "ldap" && u.Scheme != "ldaps") || !strings.HasPrefix(raw, u.Scheme+"://") {
		return fmt.Errorf("ldap[%s]: url %q must use the scheme ldap:// or ldaps:// (lower case)", backend, raw)
	}
	return nil
}

// requireMultiLabelDomain refuses a domain with fewer than two non-empty labels
// (one trailing dot ignored). A bound such as "com" or "corp" would trust every
// host under it, which defeats the SRV target pin it is meant to provide.
func requireMultiLabelDomain(backend, field, d string) error {
	labels := strings.Split(strings.TrimSuffix(d, "."), ".")
	if len(labels) < 2 || slices.Contains(labels, "") {
		return fmt.Errorf("ldap[%s]: %s %q must have at least two labels (for example corp.example.com), "+
			"not a bare TLD or empty label: a bound that broad would trust every host under it", backend, field, d)
	}
	return nil
}

// validateBareDomain checks a domain-valued field: no surrounding or embedded
// whitespace, no URL scheme, and no leading '_' (the resolver adds the
// _service._proto prefix itself).
func validateBareDomain(backend, field, d string) error {
	if d != strings.TrimSpace(d) || strings.ContainsAny(d, " \t\r\n") {
		return fmt.Errorf("ldap[%s]: %s %q must not contain whitespace", backend, field, d)
	}
	if strings.Contains(d, "://") {
		return fmt.Errorf("ldap[%s]: %s %q must be a bare domain, not a URL", backend, field, d)
	}
	if strings.HasPrefix(d, "_") {
		return fmt.Errorf("ldap[%s]: %s %q must not start with '_'; the _service._proto prefix is added automatically",
			backend, field, d)
	}
	return nil
}

// isDNSLabel reports whether s is a non-empty RFC 1035 label ([A-Za-z0-9-], not
// starting or ending with '-'). The leading underscore of an SRV service/proto
// token is added by the resolver and is therefore not part of the label.
func isDNSLabel(s string) bool {
	if s == "" || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-':
			if i == 0 || i == len(s)-1 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// validateFlagExtensions rejects non-empty values on extensions/options that
// the SSH cert format requires to be empty. Unknown keys pass through — the
// signer treats them as opaque, which lets operators add OpenSSH extensions
// (e.g. force-command, source-address) without this code knowing about them.
func validateFlagExtensions(group, field string, m map[string]string) error {
	for k, v := range m {
		if _, isFlag := flagOnlyExtensions[k]; isFlag && v != "" {
			return fmt.Errorf("group %q: %s key %q must have empty value (got %q): "+
				"flag-style SSH cert extensions carry no data and sshd rejects non-empty payloads as corrupt",
				group, field, k, v)
		}
	}
	return nil
}

// criticalOptionNames are the OpenSSH certificate critical options this config
// knows by name. A critical option only restricts when it sits in the
// certificate's critical-options section; the same name in the extensions
// section (permissions, static_attributes) is an unknown extension that sshd
// ignores, so the restriction the operator wrote simply does not exist.
var criticalOptionNames = map[string]struct{}{
	"force-command":   {},
	"source-address":  {},
	"verify-required": {},
}

// standardExtensionNames are the OpenSSH standard extensions. The reverse
// mistake is just as silent in effect but louder in failure: in critical_options
// they become critical options sshd does not recognise, and sshd refuses a
// certificate carrying an unrecognised critical option outright.
var standardExtensionNames = map[string]struct{}{
	"permit-X11-forwarding":   {},
	"permit-agent-forwarding": {},
	"permit-port-forwarding":  {},
	"permit-pty":              {},
	"permit-user-rc":          {},
	"no-touch-required":       {},
}

// validateExtensionNames checks that every name sits in the certificate section
// it belongs to. owner names the group (or self_principal) for the error.
//
//   - LoginAsIssuedExtension is Cerberus vocabulary with a client-side effect, so
//     it has exactly one source, the login_as_issued flag. Written by hand into
//     any of the three maps it is refused: in static_attributes it hides the
//     behaviour from the field that documents it, and in permissions it collides
//     with the extension the API adds, which the enclave refuses, failing every
//     /sign for the group with a 500.
//   - Critical-option names are refused in permissions and static_attributes, and
//     standard extension names in critical_options (see the two sets above).
//   - A key in both permissions and static_attributes is refused: both merge into
//     the certificate's extensions and the enclave rejects the overlap per
//     request, so the group could never sign.
func validateExtensionNames(owner string, r *CertificateRules) error {
	extensionMaps := []struct {
		field string
		m     map[string]string
	}{
		{"permissions", r.Permissions},
		{"static_attributes", r.StaticAttributes},
	}
	for _, f := range extensionMaps {
		for _, k := range slices.Sorted(maps.Keys(f.m)) {
			if k == LoginAsIssuedExtension {
				return fmt.Errorf("%s: %s is a reserved extension and cannot be set in %s; set login_as_issued: true instead",
					owner, k, f.field)
			}
			if _, isCritical := criticalOptionNames[k]; isCritical {
				return fmt.Errorf("%s: %s key %q is a critical option, not an extension: sshd ignores it here and the restriction "+
					"would silently not apply; move it to critical_options", owner, f.field, k)
			}
		}
	}
	for _, k := range slices.Sorted(maps.Keys(r.CriticalOptions)) {
		if k == LoginAsIssuedExtension {
			return fmt.Errorf("%s: %s is a reserved extension and cannot be set in critical_options; set login_as_issued: true instead",
				owner, k)
		}
		if _, isExtension := standardExtensionNames[k]; isExtension {
			return fmt.Errorf("%s: critical_options key %q is a standard extension, not a critical option: sshd refuses a "+
				"certificate with an unrecognised critical option; move it to permissions", owner, k)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(r.Permissions)) {
		if _, dup := r.StaticAttributes[k]; dup {
			return fmt.Errorf("%s: key %q is present in both permissions and static_attributes; both become certificate "+
				"extensions and the enclave rejects the overlap on every request", owner, k)
		}
	}
	return nil
}

// validateServicePrincipal rejects a service_principal that is not a full SPN.
// The value selects a keytab entry by exact component match, and keytab
// entries for HTTP services are two-component (service class + host); a bare
// hostname would silently match nothing and every ticket would be refused.
func (c *Config) validateServicePrincipal() error {
	sp := c.ServicePrincipal
	if sp == "" {
		return nil
	}
	name, _, _ := strings.Cut(sp, "@")
	if strings.ContainsAny(sp, " \t") || !strings.Contains(name, "/") || strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") {
		return fmt.Errorf("service_principal %q must be a full service principal such as \"HTTP/host.example.com\" (optionally \"@REALM\"), not a bare hostname", sp)
	}
	return nil
}

// validateSelfPrincipal checks the self-service issuance block. A disabled block
// is not validated (a stale/incomplete config must not break startup). When
// enabled it requires a non-empty realm allowlist and a usable validity, and
// applies the same flag-extension rules as groups. AllowedPrincipals under
// self_principal.certificate_rules is intentionally ignored (the principal is
// the caller's uid), so it is not validated here.
func (c *Config) validateSelfPrincipal() error {
	sp := &c.SelfPrincipal
	if !sp.Enabled {
		return nil
	}
	if len(sp.Realms) == 0 {
		return fmt.Errorf("self_principal is enabled but has no realms; list the Kerberos realms allowed to self-issue")
	}
	for i, r := range sp.Realms {
		if strings.TrimSpace(r) == "" {
			return fmt.Errorf("self_principal.realms[%d] must not be empty or whitespace", i)
		}
	}
	for i, d := range sp.Deny {
		if strings.TrimSpace(d) == "" {
			return fmt.Errorf("self_principal.deny[%d] must not be empty or whitespace", i)
		}
		// The deny set is matched by exact string against the caller's uid, so a
		// padded or comma-bearing entry would never match and would fail OPEN.
		if err := ValidatePrincipalName(d); err != nil {
			return fmt.Errorf("self_principal.deny[%d]: %w", i, err)
		}
	}
	rules := sp.CertificateRules
	if rules.Validity == "" {
		return fmt.Errorf("self_principal.certificate_rules has no validity period defined")
	}
	d, err := time.ParseDuration(rules.Validity)
	if err != nil {
		return fmt.Errorf("invalid self_principal validity duration: %w", err)
	}
	if d <= 0 {
		return fmt.Errorf("self_principal validity %v must be positive", d)
	}
	if d > messages.MaxValidity {
		return fmt.Errorf("self_principal validity %v exceeds maximum allowed %v", d, messages.MaxValidity)
	}
	if err := validateExtensionNames("self_principal", &rules); err != nil {
		return err
	}
	if err := validateFlagExtensions("self_principal", "permissions", rules.Permissions); err != nil {
		return err
	}
	if err := validateFlagExtensions("self_principal", "critical_options", rules.CriticalOptions); err != nil {
		return err
	}
	return nil
}

// oauthAllowedAlgorithms is the asymmetric JWS signing-algorithm allowlist for
// OIDC token validation. Restricting verification to these — and rejecting
// `none` and every HMAC HS* algorithm — is the config-load half of the
// algorithm-confusion defense: the verifier's keyset holds only the issuer's
// RSA/EC public keys, so an attacker cannot present an HS256 token signed with
// the public-key bytes as the shared secret. The verifier enforces the same
// allowlist again at request time.
var oauthAllowedAlgorithms = map[string]struct{}{
	"RS256": {}, "RS384": {}, "RS512": {},
	"ES256": {}, "ES384": {}, "ES512": {},
	"PS256": {}, "PS384": {}, "PS512": {},
}

// validateOAuth checks the OIDC bearer-auth block. A disabled block is not
// validated (a stale/incomplete config must not break startup). When enabled it
// requires an absolute issuer URL, at least one audience, a synthetic realm
// label, and an asymmetric-only algorithm allowlist; it bounds the leeway and
// HTTP timeout. UsernameClaim/GroupsClaim are not required here because
// applyDefaults fills them ("sub"/"groups") before LoadConfig reaches Validate.
func (c *Config) validateOAuth() error {
	o := &c.OAuth
	if !o.Enabled {
		return nil
	}
	if o.Issuer == "" {
		return fmt.Errorf("oauth is enabled but has no issuer")
	}
	u, err := url.Parse(o.Issuer)
	if err != nil {
		return fmt.Errorf("oauth issuer %q is not a valid URL: %w", o.Issuer, err)
	}
	if !u.IsAbs() || u.Host == "" {
		return fmt.Errorf("oauth issuer %q must be an absolute URL (e.g. https://idp.example.com)", o.Issuer)
	}
	// Discovery and the JWKS carry the keys that authenticate every bearer token,
	// so a cleartext issuer lets a network attacker mint their own. http is kept
	// only for a loopback IdP (local development); Warnings still flags that.
	if u.Scheme != "https" && (u.Scheme != "http" || !isLoopbackHost(u.Hostname())) {
		return fmt.Errorf("oauth.issuer %q must use https (http is accepted only for localhost or a loopback address)", o.Issuer)
	}
	if len(o.Audiences) == 0 {
		return fmt.Errorf("oauth is enabled but has no audiences; list the token audience(s) that identify this service")
	}
	for i, a := range o.Audiences {
		if strings.TrimSpace(a) == "" {
			return fmt.Errorf("oauth.audiences[%d] must not be empty or whitespace", i)
		}
	}
	if strings.TrimSpace(o.Realm) == "" {
		return fmt.Errorf("oauth is enabled but has no realm; set a synthetic realm label for OIDC identities")
	}
	if strings.Contains(o.Realm, "@") {
		return fmt.Errorf("oauth.realm %q must not contain '@'", o.Realm)
	}
	// An OIDC identity is user@<oauth.realm>. If that realm is also a Kerberos
	// realm the config knows about, the two identities are the same string: the
	// cert KeyID, audit log and rate-limit bucket cannot tell them apart, the
	// user is routed to that realm's LDAP backend, and strip_realms removes the
	// realm as it would a Kerberos one. This is the one identity-separation
	// invariant that must not depend on operator care, so it is refused at load.
	// self_principal.realms is deliberately not consulted: it is the documented
	// way to opt OIDC users into self-issuance (see Warnings).
	if where := c.kerberosRealmReference(o.Realm); where != "" {
		return fmt.Errorf("oauth.realm %q is also a Kerberos realm (%s); an OIDC identity must never be indistinguishable "+
			"from a Kerberos principal, pick a label unique to OIDC", o.Realm, where)
	}
	if len(o.Algorithms) == 0 {
		return fmt.Errorf("oauth is enabled but has no algorithms; list the JWS signing algorithms to accept")
	}
	for _, alg := range o.Algorithms {
		if _, ok := oauthAllowedAlgorithms[alg]; !ok {
			return fmt.Errorf("oauth.algorithms entry %q is not an allowed asymmetric algorithm "+
				"(permitted: RS256/384/512, ES256/384/512, PS256/384/512; none and HS* are rejected to prevent algorithm confusion)", alg)
		}
	}
	if o.Leeway < 0 {
		return fmt.Errorf("oauth.leeway must not be negative, got %v", o.Leeway)
	}
	if o.Leeway > oauthLeewayMax {
		return fmt.Errorf("oauth.leeway %v exceeds maximum %v", o.Leeway, oauthLeewayMax)
	}
	if o.HTTPTimeout < 0 {
		return fmt.Errorf("oauth.http_timeout must not be negative, got %v", o.HTTPTimeout)
	}
	if o.HTTPTimeout > oauthHTTPTimeoutMax {
		return fmt.Errorf("oauth.http_timeout %v exceeds maximum %v", o.HTTPTimeout, oauthHTTPTimeoutMax)
	}
	return nil
}

// kerberosRealmReference reports where the config names realm as a Kerberos
// realm, or "" if it does not. Comparison is case-insensitive: realm matching
// elsewhere is exact, but a label differing from a real realm only in case is a
// trap for the operator, not a separate namespace worth preserving. The sources
// are every place a Kerberos realm is stated: LDAP backend realms, strip_realms,
// require_pac_realms, the @REALM part of static members, and service_principal.
func (c *Config) kerberosRealmReference(realm string) string {
	for _, b := range c.LDAP {
		if slices.ContainsFunc(b.Realms, func(r string) bool { return strings.EqualFold(r, realm) }) {
			return fmt.Sprintf("ldap backend '%s' realms", b.Name)
		}
	}
	if slices.ContainsFunc(c.StripRealms, func(r string) bool { return strings.EqualFold(r, realm) }) {
		return "strip_realms"
	}
	if slices.ContainsFunc(c.RequirePACRealms, func(r string) bool { return strings.EqualFold(r, realm) }) {
		return "require_pac_realms"
	}
	for _, name := range slices.Sorted(maps.Keys(c.Groups)) {
		for _, m := range c.Groups[name].Members {
			if at := strings.LastIndex(m, "@"); at >= 0 && strings.EqualFold(m[at+1:], realm) {
				return fmt.Sprintf("members of group '%s'", name)
			}
		}
	}
	if _, r, ok := strings.Cut(c.ServicePrincipal, "@"); ok && strings.EqualFold(r, realm) {
		return "service_principal"
	}
	return ""
}

// Warning kinds. The string value is used directly as the slog event name at
// startup so log aggregators can key on it; the prefix follows the
// <area>.<event>[.<sub>] convention shared with the rest of the service.
const (
	WarnStaticAttributeNotNamespaced = "config.static_attribute.not_namespaced"
	WarnLDAPInsecureSkipVerify       = "config.ldap.insecure_skip_verify"
	WarnLDAPPlaintextURL             = "config.ldap.plaintext_url"
	WarnLDAPAnonymousNonLoopback     = "config.ldap.anonymous_non_loopback"
	WarnLDAPCacheTTLLong             = "config.ldap.cache_ttl_long"
	WarnLDAPRealmLowercase           = "config.ldap.realm_lowercase"
	WarnLDAPTLSModeNone              = "config.ldap.tls_mode_none"
	WarnLDAPSRVSystemRoots           = "config.ldap.srv_system_roots"
	WarnMemberMultiPartName          = "config.member.multi_part_name"
	WarnStripRealmLowercase          = "config.strip_realm.lowercase"
	WarnSelfPrincipalRealmLowercase  = "config.self_principal.realm_lowercase"
	WarnOAuthIssuerNotHTTPS          = "config.oauth.issuer_not_https"
	WarnOAuthRealmNotSelfEligible    = "config.oauth.realm_not_self_eligible"
	WarnOAuthLeewayLong              = "config.oauth.leeway_long"
	WarnObservabilityHTTPExposed     = "config.observability_http.exposed"
)

// Warning is one non-fatal configuration issue surfaced at startup. Kind is
// stable across releases (log-aggregator queries depend on it); Backend,
// Group, and Key are populated only when relevant to the warning kind, and
// Detail carries a human-readable explanation for direct operator viewing.
type Warning struct {
	Kind    string
	Backend string
	Group   string
	Key     string
	Detail  string
}

// Warnings returns non-fatal configuration issues discovered after Validate
// has passed:
//   - static_attributes keys that lack the `name@domain` namespace
//     (unnamespaced names collide if OpenSSH later standardises an extension
//     with the same bare name);
//   - LDAP backends that disable certificate verification, use plaintext
//     ldap:// against a non-loopback host, allow anonymous bind against a
//     non-loopback host, set cache_ttl greater than 5 minutes, use tls_mode:
//     none for an srv backend against a non-loopback host, or list realms in
//     lower case.
//
// All issues are reported as warnings rather than hard errors so operators
// can migrate existing deployments gradually. Results are sorted by
// (Kind, Backend, Group, Key) for stable output.
func (c *Config) Warnings() []Warning {
	var warns []Warning
	for name, group := range c.Groups {
		for k := range group.CertificateRules.StaticAttributes {
			if !strings.Contains(k, "@") {
				warns = append(warns, Warning{
					Kind:   WarnStaticAttributeNotNamespaced,
					Group:  name,
					Key:    k,
					Detail: "rename to " + k + "@<domain> per PROTOCOL.certkeys §4",
				})
			}
		}
		// Only a one-part Kerberos client name authenticates, so a member whose
		// name has a "/" before its realm (a service such as
		// host/build.example.com, an instance such as alice/admin) matches no
		// caller. The entry grants nothing; say so instead of leaving it to be
		// found as a failed login.
		for _, m := range group.Members {
			client := m
			if at := strings.LastIndex(m, "@"); at >= 0 {
				client = m[:at]
			}
			if strings.Contains(client, "/") {
				warns = append(warns, Warning{
					Kind:   WarnMemberMultiPartName,
					Group:  name,
					Key:    m,
					Detail: "multi-part Kerberos client names are refused at authentication (auth.kerberos.name_refused); this member can never match",
				})
			}
		}
	}
	if c.ObservabilityHTTP.Enabled && !isLoopbackHost(c.ObservabilityHTTP.Bind) {
		warns = append(warns, Warning{
			Kind: WarnObservabilityHTTPExposed,
			Key:  c.ObservabilityHTTP.Addr(),
			Detail: "plain-HTTP /metrics is served unauthenticated and in cleartext on a non-loopback address; " +
				"restrict it with a network ACL or security group",
		})
	}
	for i := range c.LDAP {
		b := &c.LDAP[i]
		if b.TLS.InsecureSkipVerify {
			warns = append(warns, Warning{
				Kind:    WarnLDAPInsecureSkipVerify,
				Backend: b.Name,
				Detail:  "tls.insecure_skip_verify=true disables server certificate validation",
			})
		}
		if isPlaintextLDAPNonLoopback(b.URL) {
			warns = append(warns, Warning{
				Kind:    WarnLDAPPlaintextURL,
				Backend: b.Name,
				Detail:  "url uses plaintext ldap:// against a non-loopback host; prefer ldaps://",
			})
		}
		if b.SRV != nil && b.TLSMode == LDAPTLSModeNone && !isLoopbackHost(b.SRV.Domain) {
			warns = append(warns, Warning{
				Kind:    WarnLDAPTLSModeNone,
				Backend: b.Name,
				Detail:  "srv backend uses tls_mode: none; directory traffic including bind credentials is unencrypted",
			})
		}
		if b.SRV != nil && b.TLS.CAFile == "" &&
			(b.TLSMode == LDAPTLSModeLDAPS || b.TLSMode == LDAPTLSModeStartTLS) {
			warns = append(warns, Warning{
				Kind:    WarnLDAPSRVSystemRoots,
				Backend: b.Name,
				Detail: "srv backend uses TLS without tls.ca_file, so the system's public CAs vouch for the directory's identity; " +
					"set tls.ca_file to pin your directory CA",
			})
		}
		if b.Bind.Method == LDAPBindAnonymous && !isLoopbackURL(b.URL) {
			warns = append(warns, Warning{
				Kind:    WarnLDAPAnonymousNonLoopback,
				Backend: b.Name,
				Detail:  "anonymous bind is used against a non-loopback host; consider simple or gssapi bind",
			})
		}
		if b.CacheTTL > 5*time.Minute {
			warns = append(warns, Warning{
				Kind:    WarnLDAPCacheTTLLong,
				Backend: b.Name,
				Detail:  fmt.Sprintf("cache_ttl=%v exceeds 5m; LDAP-removed users remain authorized until expiry", b.CacheTTL),
			})
		}
		for _, r := range b.Realms {
			if r != strings.ToUpper(r) {
				warns = append(warns, Warning{
					Kind:    WarnLDAPRealmLowercase,
					Backend: b.Name,
					Key:     r,
					Detail:  "Kerberos realms are conventionally uppercase; matching is case-sensitive",
				})
			}
		}
	}
	// strip_realms matching is case-sensitive against the realm the KDC returns
	// (conventionally uppercase). A lowercase entry silently strips nothing.
	for _, r := range c.StripRealms {
		if r != strings.ToUpper(r) {
			warns = append(warns, Warning{
				Kind:   WarnStripRealmLowercase,
				Key:    r,
				Detail: "Kerberos realms are conventionally uppercase; strip_realms matching is case-sensitive",
			})
		}
	}
	// self_principal.realms matching is likewise case-sensitive; a lowercase
	// entry allowlists nothing.
	if c.SelfPrincipal.Enabled {
		for _, r := range c.SelfPrincipal.Realms {
			if r != strings.ToUpper(r) {
				warns = append(warns, Warning{
					Kind:   WarnSelfPrincipalRealmLowercase,
					Key:    r,
					Detail: "Kerberos realms are conventionally uppercase; self_principal.realms matching is case-sensitive",
				})
			}
		}
	}
	// OIDC bearer-auth warnings.
	if c.OAuth.Enabled {
		if u, err := url.Parse(c.OAuth.Issuer); err == nil && u.Scheme != "https" {
			warns = append(warns, Warning{
				Kind:   WarnOAuthIssuerNotHTTPS,
				Detail: fmt.Sprintf("oauth.issuer %q is not https://; discovery and JWKS are fetched over an unauthenticated channel", c.OAuth.Issuer),
			})
		}
		// self_principal eligibility is decided by realm alone, so an OIDC user can
		// self-issue only when oauth.realm is listed in self_principal.realms. With
		// both features on and the realm unlisted, OIDC users silently never get a
		// self principal. That is the safe default and may be intended, hence a
		// warning rather than an error.
		if c.SelfPrincipal.Enabled && !slices.Contains(c.SelfPrincipal.Realms, c.OAuth.Realm) {
			warns = append(warns, Warning{
				Kind: WarnOAuthRealmNotSelfEligible,
				Key:  c.OAuth.Realm,
				Detail: fmt.Sprintf("self_principal and oauth are both enabled but oauth.realm %q is not in self_principal.realms; "+
					"OIDC users will never receive a self principal (list it there to opt OIDC users in, or ignore this if intended)",
					c.OAuth.Realm),
			})
		}
		if c.OAuth.Leeway > 2*time.Minute {
			warns = append(warns, Warning{
				Kind:   WarnOAuthLeewayLong,
				Detail: fmt.Sprintf("oauth.leeway=%v exceeds 2m; widens the window in which expired or not-yet-valid tokens are accepted", c.OAuth.Leeway),
			})
		}
	}
	slices.SortFunc(warns, func(a, b Warning) int {
		if g := cmp.Compare(a.Kind, b.Kind); g != 0 {
			return g
		}
		if g := cmp.Compare(a.Backend, b.Backend); g != 0 {
			return g
		}
		if g := cmp.Compare(a.Group, b.Group); g != 0 {
			return g
		}
		return cmp.Compare(a.Key, b.Key)
	})
	return warns
}

// isPlaintextLDAPNonLoopback returns true if rawURL is a parseable ldap://
// (not ldaps://) URL whose host is not 127.0.0.0/8, ::1, or "localhost".
// Returns false for any other input (malformed URLs fail earlier in
// validateLDAP, so we don't double-warn here).
func isPlaintextLDAPNonLoopback(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "ldap" {
		return false
	}
	return !isLoopbackHost(u.Hostname())
}

// isLoopbackURL returns true when the URL's host resolves to a loopback
// literal. Used to suppress anonymous-bind warnings for local-only
// development directories.
func isLoopbackURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return isLoopbackHost(u.Hostname())
}

func isLoopbackHost(host string) bool {
	switch host {
	case "", "localhost":
		return host == "localhost"
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}
