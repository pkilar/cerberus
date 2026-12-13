package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/pkilar/cerberus/ssh-cert-api/internal/config"
)

// garbageTokens returns n structurally valid RS256 JWTs signed by a key the IdP
// does not publish. They rotate through the three shapes go-oidc treats as "no
// cached key verifies": an unknown kid, no kid at all, and a known kid carrying a
// bad signature. Each unknown kid is fresh so nothing can be cached by kid.
func garbageTokens(t *testing.T, env *oidcTestEnv, n int) []string {
	t.Helper()
	attacker, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate attacker key: %v", err)
	}
	out := make([]string, 0, n)
	for i := range n {
		kid := ""
		switch i % 3 {
		case 0:
			kid = fmt.Sprintf("random-kid-%d", i)
		case 2:
			kid = testKeyID
		}
		out = append(out, signJWT(t, "RS256", attacker, kid, env.baseClaims()))
	}
	return out
}

func TestOIDC_GarbageTokensDoNotFloodJWKS(t *testing.T) {
	env := newOIDCTestEnv(t)
	before := env.jwksHits.Load()

	for _, tok := range garbageTokens(t, env, 50) {
		if _, err := env.authenticate(t, tok); err == nil {
			t.Fatal("garbage token authenticated")
		}
	}

	if got := env.jwksHits.Load() - before; got > 1 {
		t.Fatalf("50 garbage tokens caused %d JWKS fetches, want at most 1", got)
	}
}

// fakeClock is the cooldown clock for jwksKeySet.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// useFakeClock moves the key set's refresh cooldown onto a fake clock whose
// "last fetch" is the startup fetch, and returns it.
func (e *oidcTestEnv) useFakeClock() *fakeClock {
	clock := &fakeClock{t: time.Now()}
	ks := e.auth.keySet
	ks.mu.Lock()
	ks.now = clock.Now
	ks.lastAttempt = clock.Now()
	// Age the startup key set from the fake clock's origin too.
	old := ks.keys.Load()
	ks.keys.Store(&keySnapshot{all: old.all, byKid: old.byKid, fetchedAt: clock.Now()})
	ks.mu.Unlock()
	return clock
}

func (e *oidcTestEnv) serveJWKS(h http.HandlerFunc) { e.jwksOverride.Store(&h) }

// serveKeys makes the IdP publish exactly the given keys, keyed by kid.
func (e *oidcTestEnv) serveKeys(keys map[string]*rsa.PublicKey) {
	var set jose.JSONWebKeySet
	for kid, pub := range keys {
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: pub, KeyID: kid, Algorithm: "RS256", Use: "sig"})
	}
	e.serveJWKS(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(set)
	})
}

func (e *oidcTestEnv) mustAuthenticate(t *testing.T, token string) {
	t.Helper()
	if _, err := e.authenticate(t, token); err != nil {
		t.Fatalf("authenticate: %v", err)
	}
}

func TestOIDC_GarbageTokensOneRefetchPerInterval(t *testing.T) {
	env := newOIDCTestEnv(t)
	clock := env.useFakeClock()
	garbage := garbageTokens(t, env, 50)

	// Inside the cooldown the IdP is not contacted at all.
	before := env.jwksHits.Load()
	for _, tok := range garbage {
		if _, err := env.authenticate(t, tok); err == nil {
			t.Fatal("garbage token authenticated")
		}
	}
	if got := env.jwksHits.Load() - before; got != 0 {
		t.Fatalf("garbage inside the cooldown caused %d JWKS fetches, want 0", got)
	}

	// Once the interval has passed, the whole flood buys exactly one refetch.
	clock.Advance(jwksMinRefreshInterval)
	for _, tok := range garbage {
		if _, err := env.authenticate(t, tok); err == nil {
			t.Fatal("garbage token authenticated")
		}
	}
	if got := env.jwksHits.Load() - before; got != 1 {
		t.Fatalf("50 garbage tokens after the interval caused %d JWKS fetches, want 1", got)
	}
}

func TestOIDC_ValidTokenNeverFetches(t *testing.T) {
	env := newOIDCTestEnv(t)
	clock := env.useFakeClock()
	clock.Advance(10 * jwksMinRefreshInterval) // a refetch would be allowed
	before := env.jwksHits.Load()

	for range 10 {
		env.mustAuthenticate(t, env.signRS256(t, env.baseClaims()))
	}
	if got := env.jwksHits.Load() - before; got != 0 {
		t.Fatalf("valid tokens caused %d JWKS fetches, want 0", got)
	}
}

func TestOIDC_RotatedKeyVerifiesAfterInterval(t *testing.T) {
	env := newOIDCTestEnv(t)
	clock := env.useFakeClock()

	rotated, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	const rotatedKID = "rotated-key"
	env.serveKeys(map[string]*rsa.PublicKey{testKeyID: &env.priv.PublicKey, rotatedKID: &rotated.PublicKey})
	token := signJWT(t, "RS256", rotated, rotatedKID, env.baseClaims())

	before := env.jwksHits.Load()
	if _, err := env.authenticate(t, token); err == nil {
		t.Fatal("rotated key must not verify inside the cooldown")
	}
	if got := env.jwksHits.Load() - before; got != 0 {
		t.Fatalf("fetches inside the cooldown = %d, want 0", got)
	}

	clock.Advance(jwksMinRefreshInterval)
	env.mustAuthenticate(t, token)
	if got := env.jwksHits.Load() - before; got != 1 {
		t.Fatalf("fetches after the interval = %d, want 1", got)
	}

	// The new keys are cached: no further fetch, and the old key still works.
	env.mustAuthenticate(t, token)
	env.mustAuthenticate(t, env.signRS256(t, env.baseClaims()))
	if got := env.jwksHits.Load() - before; got != 1 {
		t.Fatalf("fetches after caching = %d, want 1", got)
	}
}

func TestOIDC_OversizeJWKSRejected(t *testing.T) {
	env := newOIDCTestEnv(t)
	clock := env.useFakeClock()

	// A well-formed JWKS holding a usable key, padded past the cap, so only the
	// size limit can reject it.
	good, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key: &env.priv.PublicKey, KeyID: "padded", Algorithm: "RS256", Use: "sig",
	}}})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	body := fmt.Sprintf(`{"padding":%q,"keys":%s}`, strings.Repeat("A", jwksMaxResponseBytes), good[len(`{"keys":`):len(good)-1])
	env.serveJWKS(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) })

	_, err = env.auth.keySet.fetch(t.Context())
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversize JWKS: got err %v, want a size-limit rejection", err)
	}

	// Through the verifier: the refresh fails and the startup keys stay in use.
	clock.Advance(jwksMinRefreshInterval)
	env.mustAuthenticate(t, env.signRS256(t, env.baseClaims()))
	token := signJWT(t, "RS256", env.priv, "padded", env.baseClaims())
	if _, err := env.authenticate(t, token); err == nil {
		t.Fatal("key from the rejected oversize JWKS must not be trusted")
	}
}

func TestOIDC_NonOKJWKSRejectedKeepsPreviousKeys(t *testing.T) {
	env := newOIDCTestEnv(t)
	clock := env.useFakeClock()

	rotated, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	// A valid, usable key set behind a 500: only the status can reject it.
	var set jose.JSONWebKeySet
	set.Keys = []jose.JSONWebKey{{Key: &rotated.PublicKey, KeyID: "rotated-key", Algorithm: "RS256", Use: "sig"}}
	env.serveJWKS(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(set)
	})

	_, err = env.auth.keySet.fetch(t.Context())
	if err == nil || !strings.Contains(err.Error(), "unexpected status") {
		t.Fatalf("500 JWKS: got err %v, want a status rejection", err)
	}

	clock.Advance(jwksMinRefreshInterval)
	before := env.jwksHits.Load()
	rotatedToken := signJWT(t, "RS256", rotated, "rotated-key", env.baseClaims())
	if _, err := env.authenticate(t, rotatedToken); err == nil {
		t.Fatal("key from a 500 response must not be trusted")
	}
	env.mustAuthenticate(t, env.signRS256(t, env.baseClaims()))

	// The failed attempt still starts the cooldown.
	if _, err := env.authenticate(t, rotatedToken); err == nil {
		t.Fatal("key from a 500 response must not be trusted")
	}
	if got := env.jwksHits.Load() - before; got != 1 {
		t.Fatalf("fetches = %d, want 1 (the failed attempt starts the cooldown)", got)
	}
}

func TestOIDC_ConcurrentBadTokensOneFetch(t *testing.T) {
	env := newOIDCTestEnv(t)
	clock := env.useFakeClock()
	clock.Advance(jwksMinRefreshInterval)

	release := make(chan struct{})
	env.serveJWKS(func(w http.ResponseWriter, _ *http.Request) {
		<-release
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
			Key: &env.priv.PublicKey, KeyID: testKeyID, Algorithm: "RS256", Use: "sig",
		}}})
	})
	before := env.jwksHits.Load()

	tokens := garbageTokens(t, env, 20)
	var wg sync.WaitGroup
	for _, tok := range tokens {
		wg.Go(func() {
			if _, err := env.authenticate(t, tok); err == nil {
				t.Error("garbage token authenticated")
			}
		})
	}
	// Hold the single fetch open until every caller has had time to pile up.
	for env.jwksHits.Load()-before == 0 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()

	if got := env.jwksHits.Load() - before; got != 1 {
		t.Fatalf("20 concurrent bad tokens caused %d JWKS fetches, want 1", got)
	}
}

func TestNewOIDCAuthenticator_JWKSFailureAbortsStartup(t *testing.T) {
	for name, jwks := range map[string]http.HandlerFunc{
		"non-200":  func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) },
		"no keys":  func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{"keys":[]}`) },
		"not json": func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `<html>`) },
		"symmetric": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"keys":[{"kty":"oct","k":"c2VjcmV0","use":"sig"}]}`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			var issuer string
			mux := http.NewServeMux()
			mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "jwks_uri": issuer + "/jwks"})
			})
			mux.HandleFunc("/jwks", jwks)
			srv := httptest.NewServer(mux)
			t.Cleanup(srv.Close)
			issuer = srv.URL

			_, err := NewOIDCAuthenticator(t.Context(), config.OAuthConfig{
				Enabled: true, Issuer: issuer, Audiences: []string{"cerberus"}, UsernameClaim: "sub",
				Realm: "OIDC", Algorithms: []string{"RS256"}, HTTPTimeout: 5 * time.Second,
			})
			if err == nil || !strings.Contains(err.Error(), "initial jwks fetch") {
				t.Fatalf("got err %v, want an initial JWKS fetch failure", err)
			}
		})
	}
}

func TestSigningKey(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa: %v", err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ec: %v", err)
	}
	tests := []struct {
		name string
		jwk  jose.JSONWebKey
		algs []string
		want bool
	}{
		{"rsa sig", jose.JSONWebKey{Key: &rsaKey.PublicKey, Use: "sig"}, []string{"RS256"}, true},
		{"rsa no use", jose.JSONWebKey{Key: &rsaKey.PublicKey}, []string{"PS256"}, true},
		{"ec sig", jose.JSONWebKey{Key: &ecKey.PublicKey, Use: "sig"}, []string{"ES256"}, true},
		{"encryption use", jose.JSONWebKey{Key: &rsaKey.PublicKey, Use: "enc"}, []string{"RS256"}, false},
		{"private key", jose.JSONWebKey{Key: rsaKey, Use: "sig"}, []string{"RS256"}, false},
		{"own alg not allowed", jose.JSONWebKey{Key: &rsaKey.PublicKey, Algorithm: "RS512"}, []string{"RS256"}, false},
		{"own alg allowed", jose.JSONWebKey{Key: &rsaKey.PublicKey, Algorithm: "RS256"}, []string{"RS256"}, true},
		{"rsa key, ec-only allowlist", jose.JSONWebKey{Key: &rsaKey.PublicKey}, []string{"ES256"}, false},
		{"ec key, rsa-only allowlist", jose.JSONWebKey{Key: &ecKey.PublicKey}, []string{"RS256"}, false},
		{"symmetric", jose.JSONWebKey{Key: []byte("secret"), Use: "sig"}, []string{"RS256"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := signingKey(&tt.jwk, tt.algs); got != tt.want {
				t.Fatalf("signingKey = %v, want %v", got, tt.want)
			}
		})
	}
}

// withdrawTestKey makes the IdP publish a single unrelated key: testKeyID is
// withdrawn without the IdP ever issuing a token that fails to verify.
func (e *oidcTestEnv) withdrawTestKey(t *testing.T) {
	t.Helper()
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	e.serveKeys(map[string]*rsa.PublicKey{"replacement-key": &other.PublicKey})
}

func TestOIDC_WithdrawnKeyStopsVerifyingAfterMaxAge(t *testing.T) {
	env := newOIDCTestEnv(t)
	clock := env.useFakeClock()
	token := env.signRS256(t, env.baseClaims())
	env.withdrawTestKey(t)
	before := env.jwksHits.Load()

	// Inside the maximum age the cached key is still trusted, with no fetch.
	clock.Advance(jwksMaxAge - time.Second)
	env.mustAuthenticate(t, token)
	if got := env.jwksHits.Load() - before; got != 0 {
		t.Fatalf("fetches inside the maximum age = %d, want 0", got)
	}

	// Past it the set is refreshed first, and the withdrawn key is gone. No token
	// failed to verify in between.
	clock.Advance(2 * time.Second)
	if _, err := env.authenticate(t, token); err == nil {
		t.Fatal("token signed by a withdrawn key verified after the maximum age")
	}
	if got := env.jwksHits.Load() - before; got != 1 {
		t.Fatalf("fetches after the maximum age = %d, want 1", got)
	}
}

func TestOIDC_UnreachableIdPPastMaxAgeFailsClosed(t *testing.T) {
	logs := captureLogs(t)
	env := newOIDCTestEnv(t)
	clock := env.useFakeClock()
	token := env.signRS256(t, env.baseClaims())
	env.serveJWKS(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	before := env.jwksHits.Load()

	clock.Advance(jwksMaxAge + time.Second)
	for i := range 5 {
		if _, err := env.authenticate(t, token); err == nil {
			t.Fatalf("request %d: stale keys verified a token while the IdP was down", i)
		}
	}
	// One failed attempt, then the cooldown holds the rest back.
	if got := env.jwksHits.Load() - before; got != 1 {
		t.Fatalf("JWKS fetches while the IdP was down = %d, want 1", got)
	}
	if got := strings.Count(logs.String(), "oidc.jwks.stale"); got != 1 {
		t.Fatalf("oidc.jwks.stale logged %d times for 5 requests, want 1:\n%s", got, logs.String())
	}

	// Once the IdP is back and the cooldown has passed, verification resumes.
	env.jwksOverride.Store(nil)
	clock.Advance(jwksMinRefreshInterval)
	env.mustAuthenticate(t, token)
	if !strings.Contains(logs.String(), "oidc.jwks.recovered") {
		t.Fatalf("recovery not logged:\n%s", logs.String())
	}

	// A second outage is a new transition and is logged again.
	env.serveJWKS(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	clock.Advance(jwksMaxAge + time.Second)
	if _, err := env.authenticate(t, token); err == nil {
		t.Fatal("stale keys verified a token during the second outage")
	}
	if got := strings.Count(logs.String(), "oidc.jwks.stale"); got != 2 {
		t.Fatalf("oidc.jwks.stale logged %d times across two outages, want 2", got)
	}
}

func TestOIDC_WithinMaxAgeUsesCacheWithoutFetching(t *testing.T) {
	env := newOIDCTestEnv(t)
	clock := env.useFakeClock()
	clock.Advance(jwksMaxAge - time.Second)
	before := env.jwksHits.Load()

	for range 10 {
		env.mustAuthenticate(t, env.signRS256(t, env.baseClaims()))
	}
	if got := env.jwksHits.Load() - before; got != 0 {
		t.Fatalf("valid tokens inside the maximum age caused %d JWKS fetches, want 0", got)
	}
}

func TestOIDC_ConcurrentVerificationsAtExpiryShareOneFetch(t *testing.T) {
	env := newOIDCTestEnv(t)
	clock := env.useFakeClock()
	clock.Advance(jwksMaxAge + time.Second)

	release := make(chan struct{})
	env.serveJWKS(func(w http.ResponseWriter, _ *http.Request) {
		<-release
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
			Key: &env.priv.PublicKey, KeyID: testKeyID, Algorithm: "RS256", Use: "sig",
		}}})
	})
	before := env.jwksHits.Load()

	token := env.signRS256(t, env.baseClaims())
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := env.authenticate(t, token); err != nil {
				t.Errorf("authenticate: %v", err)
			}
		})
	}
	// Bounded wait: with no refresh at expiry nothing ever reaches the IdP.
	for deadline := time.Now().Add(2 * time.Second); env.jwksHits.Load()-before == 0 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()

	if got := env.jwksHits.Load() - before; got != 1 {
		t.Fatalf("20 concurrent verifications at expiry caused %d JWKS fetches, want 1", got)
	}
}
