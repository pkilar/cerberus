package auth

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// An nbf that is not a JSON number cannot be compared with the clock, so the
// token is refused. A quoted number matters most: the OIDC library accepts it
// and does not check the time it names.
func TestOIDC_NonNumericNBFRejected(t *testing.T) {
	t.Parallel()
	env := newOIDCTestEnv(t)
	past := env.now.Add(-time.Minute).Unix()
	withNBF := func(nbf any) string {
		claims := env.baseClaims()
		claims["nbf"] = nbf
		return env.signRS256(t, claims)
	}

	if _, err := env.authenticate(t, withNBF(past)); err != nil {
		t.Fatalf("numeric nbf in the past refused: %v", err)
	}

	const notNumeric = `claim "nbf" is not a numeric date`
	const unparsable = "failed to unmarshal claims"
	for _, tt := range []struct {
		name string
		nbf  any
		want string
	}{
		{"quoted future time", "4102444800", notNumeric},
		{"quoted past time", "1", notNumeric},
		{"boolean", true, unparsable},
		{"object", map[string]any{"at": past}, unparsable},
		{"garbage string", "1e-9x", unparsable},
	} {
		user, err := env.authenticate(t, withNBF(tt.nbf))
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: (user %+v, err %v), want a refusal containing %q", tt.name, user, err, tt.want)
		}
	}
}

// Only the configured signing algorithms are accepted, even from the issuer's
// own key when its JWK does not name an algorithm.
func TestOIDC_UnconfiguredAlgRejected(t *testing.T) {
	t.Parallel()
	env := newOIDCTestEnv(t) // configured with algorithms [RS256]

	serve := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
			Key: env.priv.Public(), KeyID: testKeyID, Use: "sig",
		}}})
	})
	env.jwksOverride.Store(&serve)
	// Age the cached key set so the next token makes it fetch the one above.
	ks := env.auth.keySet
	later := time.Now().Add(jwksMaxAge + time.Minute)
	ks.mu.Lock()
	ks.now = func() time.Time { return later }
	ks.mu.Unlock()

	if _, err := env.authenticate(t, env.signRS256(t, env.baseClaims())); err != nil {
		t.Fatalf("RS256 token refused: %v", err)
	}
	if got := env.jwksHits.Load(); got != 2 {
		t.Fatalf("JWKS fetches = %d, want 2 (the key set without alg was not loaded)", got)
	}

	for _, alg := range []jose.SignatureAlgorithm{jose.RS512, jose.PS256} {
		user, err := env.authenticate(t, signJWT(t, alg, env.priv, testKeyID, env.baseClaims()))
		// "malformed jwt" is the verifier refusing the header, before any key is consulted.
		if err == nil || !strings.Contains(err.Error(), "oidc: malformed jwt: ") ||
			!strings.Contains(err.Error(), "unexpected signature algorithm") {
			t.Errorf("%s: (user %+v, err %v), want an unexpected-algorithm refusal", alg, user, err)
		}
	}
}
