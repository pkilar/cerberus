package config

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
)

// policyDigestView is the subset of the configuration that decides who may
// obtain which certificate principals and options. Everything that changes what
// a given identity is issued belongs here; everything that only decides how the
// service reaches a directory, trusts a token or listens on the network does
// not. Excluding the latter keeps secret-derived material (keytab, bind
// passwords, CA paths) out of the digest and stops it churning on unrelated
// edits.
//
// OAuth and LDAP are pointers/slices tagged omitempty so a configuration that
// uses neither serialises to exactly the bytes it did before these fields
// existed: the digest is what cssh clients compare to decide a cached
// certificate is stale, and a changed shape would make every client re-sign on
// upgrade. TestPolicyFingerprint_StableWithoutOAuthOrLDAP pins this.
type policyDigestView struct {
	Groups        map[string]Group
	StripRealms   []string
	SelfPrincipal SelfPrincipalConfig
	OAuth         *oauthPolicyView `json:",omitempty"`
	LDAP          []ldapPolicyView `json:",omitempty"`
}

// oauthPolicyView is the part of the OIDC settings that decides who an OIDC
// identity is and which groups it asserts: the realm label it carries (and so
// whether self_principal covers it), the claim its short uid is read from, and
// the claim its groups are read from. The issuer, audiences, algorithms, leeway
// and HTTP timeout decide whether a token is accepted, not what an accepted
// identity is issued, and are excluded.
type oauthPolicyView struct {
	Realm         string
	UsernameClaim string
	GroupsClaim   string
}

// ldapPolicyView is the part of an LDAP backend that decides which directory
// answers for a user and which group DNs come back: its name (what a group's
// ldap_backend refers to), the Kerberos realms routed to it, the user search
// base and filter, and the attribute group membership is read from. URL, SRV,
// TLS mode, bind credentials, CA settings, timeouts and cache TTLs say where
// and how to ask, not what the answer means, and are excluded.
type ldapPolicyView struct {
	Name                string
	Realms              []string
	UserBaseDN          string
	UserFilter          string
	GroupMembershipAttr string
}

// PolicyFingerprint returns a stable SHA-256 hex digest of the authorization
// policy: groups, strip_realms, self_principal, the OIDC identity and group
// claim settings (when oauth is enabled) and the LDAP routing and query fields
// (when backends are configured). The host returns it on every successful /sign
// response and from GET /policy so a client can tell that a cached certificate
// was issued under a policy that has since changed — for example a principal
// mapping enabled after the certificate was minted, or an LDAP user filter
// edited so a different set of people resolve to a group — and re-sign instead
// of reusing the certificate until it expires. encoding/json sorts map keys, so
// the digest is deterministic across processes and hosts that load the same
// configuration; backends are ordered by name and each backend's realms are
// sorted, since neither order means anything.
func (c *Config) PolicyFingerprint() string {
	view := policyDigestView{Groups: c.Groups, StripRealms: c.StripRealms, SelfPrincipal: c.SelfPrincipal}
	if c.OAuth.Enabled {
		view.OAuth = &oauthPolicyView{
			Realm:         c.OAuth.Realm,
			UsernameClaim: c.OAuth.UsernameClaim,
			GroupsClaim:   c.OAuth.GroupsClaim,
		}
	}
	for _, b := range c.LDAP {
		view.LDAP = append(view.LDAP, ldapPolicyView{
			Name:                b.Name,
			Realms:              slices.Sorted(slices.Values(b.Realms)),
			UserBaseDN:          b.UserBaseDN,
			UserFilter:          b.UserFilter,
			GroupMembershipAttr: b.GroupMembershipAttr,
		})
	}
	slices.SortFunc(view.LDAP, func(a, b ldapPolicyView) int { return cmp.Compare(a.Name, b.Name) })
	data, err := json.Marshal(view)
	if err != nil {
		// The view holds only strings, slices, maps and structs of those, so
		// Marshal cannot fail today; keep the function total rather than panic.
		return "unavailable"
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
