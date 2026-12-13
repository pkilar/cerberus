package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/sync/singleflight"
)

const (
	// jwksMinRefreshInterval is the minimum gap between two JWKS fetch attempts
	// (successful or not). go-oidc's RemoteKeySet refetches on every token that no
	// cached key verifies, and that check runs before the rate limiter, so any
	// unauthenticated caller could turn each garbage Bearer token into an IdP
	// request. Rotated keys therefore become usable up to this long after the IdP
	// starts signing with them.
	jwksMinRefreshInterval = 30 * time.Second

	// jwksMaxAge is how long a fetched key set may be trusted. A key the IdP has
	// withdrawn must stop verifying within this bound even when no token ever
	// fails to verify; past it the set is refreshed first, and if that does not
	// yield a fresh set verification fails closed.
	jwksMaxAge = 15 * time.Minute

	// jwksMaxResponseBytes caps the JWKS body we are willing to read.
	jwksMaxResponseBytes = 1 << 20
)

// keySnapshot is one immutable fetch result. Verification follows go-oidc's
// RemoteKeySet: a token with a kid is tried only against keys carrying that kid,
// a token without one against every key. Each candidate list is an
// oidc.StaticKeySet, which does the signature check.
type keySnapshot struct {
	all   *oidc.StaticKeySet
	byKid map[string]*oidc.StaticKeySet
	// fetchedAt is when the IdP returned this key set; jwksMaxAge counts from it.
	fetchedAt time.Time
}

func newKeySnapshot(keys []jose.JSONWebKey, fetchedAt time.Time) *keySnapshot {
	snap := &keySnapshot{all: &oidc.StaticKeySet{}, byKid: map[string]*oidc.StaticKeySet{}, fetchedAt: fetchedAt}
	for _, key := range keys {
		snap.all.PublicKeys = append(snap.all.PublicKeys, key.Key)
		if key.KeyID == "" {
			continue
		}
		set, ok := snap.byKid[key.KeyID]
		if !ok {
			set = &oidc.StaticKeySet{}
			snap.byKid[key.KeyID] = set
		}
		set.PublicKeys = append(set.PublicKeys, key.Key)
	}
	return snap
}

// verify checks jwt against the keys its header's kid selects.
func (s *keySnapshot) verify(ctx context.Context, jwt string, algs []jose.SignatureAlgorithm) ([]byte, error) {
	jws, err := jose.ParseSignedCompact(jwt, algs)
	if err != nil {
		return nil, fmt.Errorf("parsing jwt: %w", err)
	}
	if len(jws.Signatures) == 0 {
		return nil, errors.New("jwt has no signature")
	}
	// Like go-oidc, only the first signature counts; compact JWTs carry one.
	set := s.all
	if kid := jws.Signatures[0].Header.KeyID; kid != "" {
		if set = s.byKid[kid]; set == nil {
			return nil, fmt.Errorf("no key with kid %q", kid)
		}
	}
	return set.VerifySignature(ctx, jwt)
}

var (
	errJWKSRefreshCooldown = errors.New("jwks refresh attempted too recently")
	errJWKSStale           = errors.New("cached jwks is older than the maximum age and could not be refreshed")
)

// jwksKeySet is an oidc.KeySet that verifies signatures against an in-memory set
// of the issuer's public keys and refetches that set at most once per
// jwksMinRefreshInterval. The cryptography is delegated to oidc.StaticKeySet;
// this type only decides when the key set may change. Algorithm, issuer, and
// audience policy stay with the IDTokenVerifier that wraps it.
type jwksKeySet struct {
	url    string
	client *http.Client
	// algs is the signing-algorithm allowlist; fetched keys outside its families
	// are dropped.
	algs        []string
	jwsAlgs     []jose.SignatureAlgorithm
	minInterval time.Duration
	// now is injectable so tests can move the cooldown clock.
	now func() time.Time

	keys  atomic.Pointer[keySnapshot]
	group singleflight.Group
	// stale is set while the cached keys are older than jwksMaxAge and could not
	// be refreshed, so the transition is logged once rather than per request.
	stale atomic.Bool

	mu          sync.Mutex // guards lastAttempt
	lastAttempt time.Time
}

var _ oidc.KeySet = (*jwksKeySet)(nil)

// newJWKSKeySet fetches the initial key set and fails if it cannot, so a
// misconfigured jwks_uri stops startup instead of surfacing on the first login.
func newJWKSKeySet(ctx context.Context, url string, client *http.Client, algs []string) (*jwksKeySet, error) {
	k := &jwksKeySet{
		url:         url,
		client:      client,
		algs:        slices.Clone(algs),
		minInterval: jwksMinRefreshInterval,
		now:         time.Now,
	}
	for _, alg := range algs {
		k.jwsAlgs = append(k.jwsAlgs, jose.SignatureAlgorithm(alg))
	}
	k.lastAttempt = k.now()
	keys, err := k.fetch(ctx)
	if err != nil {
		return nil, fmt.Errorf("initial jwks fetch from %q failed: %w", url, err)
	}
	k.keys.Store(keys)
	return k, nil
}

// VerifySignature implements oidc.KeySet. A key set older than jwksMaxAge is
// refreshed first, and if it is still too old afterwards (the fetch failed or the
// cooldown declined it) verification fails closed: stale keys are never used.
// Otherwise it tries the current keys first; only when none verifies does it ask
// for a refresh, which the cooldown usually declines, and then retries once if
// the key set changed.
func (k *jwksKeySet) VerifySignature(ctx context.Context, jwt string) ([]byte, error) {
	current := k.keys.Load()
	if k.expired(current) {
		k.refresh(ctx)
		if current = k.keys.Load(); k.expired(current) {
			if k.stale.CompareAndSwap(false, true) {
				slog.Warn("oidc.jwks.stale", "fetched_at", current.fetchedAt, "max_age", jwksMaxAge)
			}
			return nil, errJWKSStale
		}
	}
	payload, err := current.verify(ctx, jwt, k.jwsAlgs)
	if err == nil {
		return payload, nil
	}
	k.refresh(ctx)
	if next := k.keys.Load(); next != current {
		return next.verify(ctx, jwt, k.jwsAlgs)
	}
	return nil, err
}

// expired reports whether snap is older than jwksMaxAge.
func (k *jwksKeySet) expired(snap *keySnapshot) bool {
	return k.currentTime().Sub(snap.fetchedAt) > jwksMaxAge
}

// currentTime reads the clock under the lock that guards its test seam.
func (k *jwksKeySet) currentTime() time.Time {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.now()
}

// refresh refetches the key set unless a fetch was attempted within minInterval.
// Concurrent callers share one in-flight fetch and wait for its outcome; a caller
// that arrives after it finishes finds the cooldown running and returns at once.
func (k *jwksKeySet) refresh(ctx context.Context) {
	ch := k.group.DoChan("jwks", func() (any, error) {
		k.mu.Lock()
		now := k.now()
		if now.Sub(k.lastAttempt) < k.minInterval {
			k.mu.Unlock()
			return nil, errJWKSRefreshCooldown
		}
		k.lastAttempt = now
		k.mu.Unlock()

		// The fetch is shared by every waiter, so it must not die with the one
		// request whose context happened to start it; the client timeout bounds it.
		keys, err := k.fetch(context.WithoutCancel(ctx))
		if err != nil {
			slog.Warn("oidc.jwks.refresh_failed", "error", err)
			return nil, err
		}
		k.keys.Store(keys)
		slog.Info("oidc.jwks.refreshed")
		if k.stale.CompareAndSwap(true, false) {
			slog.Info("oidc.jwks.recovered")
		}
		return nil, nil
	})
	select {
	case <-ctx.Done():
	case <-ch:
	}
}

// fetch downloads and parses the JWKS. It requires HTTP 200, caps the body, and
// keeps only usable public signing keys; an empty result is an error so a bad
// response can never replace a working key set.
func (k *jwksKeySet) fetch(ctx context.Context) (*keySnapshot, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.url, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-cache")

	resp, err := k.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %s", resp.Status)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, jwksMaxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}
	if len(body) > jwksMaxResponseBytes {
		return nil, fmt.Errorf("response exceeds %d bytes", jwksMaxResponseBytes)
	}

	var doc struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	var usable []jose.JSONWebKey
	for _, raw := range doc.Keys {
		var jwk jose.JSONWebKey
		// RFC 7517 section 5: skip members we cannot parse rather than reject the set.
		if err := json.Unmarshal(raw, &jwk); err != nil {
			continue
		}
		if signingKey(&jwk, k.algs) {
			usable = append(usable, jwk)
		}
	}
	if len(usable) == 0 {
		return nil, errors.New("no usable signing keys in response")
	}
	return newKeySnapshot(usable, k.currentTime()), nil
}

// signingKey reports whether jwk may be used to verify tokens under
// algs: a public key (never private or symmetric material) not marked for another
// use, whose own alg (if any) is allowed and whose type matches an allowed family.
func signingKey(jwk *jose.JSONWebKey, algs []string) bool {
	if (jwk.Use != "" && jwk.Use != "sig") || !jwk.Valid() || !jwk.IsPublic() {
		return false
	}
	if jwk.Algorithm != "" && !slices.Contains(algs, jwk.Algorithm) {
		return false
	}
	var prefixes []string
	switch jwk.Key.(type) {
	case *rsa.PublicKey:
		prefixes = []string{"RS", "PS"}
	case *ecdsa.PublicKey:
		prefixes = []string{"ES"}
	default:
		return false
	}
	allowed := slices.ContainsFunc(algs, func(alg string) bool {
		return slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(alg, p) })
	})
	return allowed
}
