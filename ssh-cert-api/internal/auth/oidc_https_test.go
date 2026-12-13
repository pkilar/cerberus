package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/pkilar/cerberus/ssh-cert-api/internal/config"
)

// httpsIdP is an https issuer whose discovery document names jwksURI, plus a
// cleartext server that records whether anything ever reaches it.
type httpsIdP struct {
	tls       *httptest.Server
	plain     *httptest.Server
	plainHits atomic.Int32
	priv      *rsa.PrivateKey
	// jwksHandler serves /jwks on the TLS server.
	jwksHandler atomic.Pointer[http.HandlerFunc]
}

func (i *httpsIdP) jwksDoc() jose.JSONWebKeySet {
	return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &i.priv.PublicKey, KeyID: testKeyID, Algorithm: "RS256", Use: "sig"}}}
}

// newHTTPSIdP starts the servers. jwksURI maps the two server URLs to the
// jwks_uri the discovery document advertises.
func newHTTPSIdP(t *testing.T, jwksURI func(tlsURL, plainURL string) string) *httpsIdP {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	idp := &httpsIdP{priv: priv}
	idp.plain = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		idp.plainHits.Add(1)
		_ = json.NewEncoder(w).Encode(idp.jwksDoc())
	}))
	t.Cleanup(idp.plain.Close)

	mux := http.NewServeMux()
	idp.tls = httptest.NewTLSServer(mux)
	t.Cleanup(idp.tls.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":   idp.tls.URL,
			"jwks_uri": jwksURI(idp.tls.URL, idp.plain.URL),
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		if h := idp.jwksHandler.Load(); h != nil {
			(*h)(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(idp.jwksDoc())
	})
	return idp
}

func (i *httpsIdP) config() config.OAuthConfig {
	return config.OAuthConfig{
		Enabled: true, Issuer: i.tls.URL, Audiences: []string{"cerberus"}, UsernameClaim: "sub",
		GroupsClaim: "groups", Realm: "OIDC", Algorithms: []string{"RS256"}, HTTPTimeout: 5 * time.Second,
	}
}

func TestOIDC_HTTPSIssuerRejectsCleartextJWKSURI(t *testing.T) {
	idp := newHTTPSIdP(t, func(_, plainURL string) string { return plainURL + "/jwks" })

	_, err := newOIDCAuthenticator(t.Context(), idp.config(), idp.tls.Client().Transport)
	if err == nil || !strings.Contains(err.Error(), "jwks_uri") {
		t.Fatalf("https issuer advertising an http jwks_uri: got err %v, want an error naming jwks_uri", err)
	}
	if got := idp.plainHits.Load(); got != 0 {
		t.Fatalf("cleartext server received %d requests, want 0", got)
	}
}

func TestOIDC_JWKSRedirectToCleartextRefused(t *testing.T) {
	idp := newHTTPSIdP(t, func(tlsURL, _ string) string { return tlsURL + "/jwks" })
	redirect := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, idp.plain.URL+"/jwks", http.StatusFound)
	})
	idp.jwksHandler.Store(&redirect)

	_, err := newOIDCAuthenticator(t.Context(), idp.config(), idp.tls.Client().Transport)
	if err == nil {
		t.Fatal("JWKS endpoint redirecting to http: construction succeeded, want an error")
	}
	if got := idp.plainHits.Load(); got != 0 {
		t.Fatalf("cleartext server received %d requests after the redirect, want 0 (err: %v)", got, err)
	}
}

func TestOIDC_JWKSRefreshRedirectToCleartextRefused(t *testing.T) {
	idp := newHTTPSIdP(t, func(tlsURL, _ string) string { return tlsURL + "/jwks" })
	a, err := newOIDCAuthenticator(t.Context(), idp.config(), idp.tls.Client().Transport)
	if err != nil {
		t.Fatalf("newOIDCAuthenticator: %v", err)
	}
	redirect := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, idp.plain.URL+"/jwks", http.StatusFound)
	})
	idp.jwksHandler.Store(&redirect)

	if _, err := a.keySet.fetch(t.Context()); err == nil {
		t.Fatal("refresh following a redirect to http succeeded, want an error")
	}
	if got := idp.plainHits.Load(); got != 0 {
		t.Fatalf("cleartext server received %d requests after the redirect, want 0", got)
	}
}

func TestOIDC_HTTPSIssuerHTTPSJWKSVerifiesToken(t *testing.T) {
	idp := newHTTPSIdP(t, func(tlsURL, _ string) string { return tlsURL + "/jwks" })
	a, err := newOIDCAuthenticator(t.Context(), idp.config(), idp.tls.Client().Transport)
	if err != nil {
		t.Fatalf("newOIDCAuthenticator: %v", err)
	}
	now := time.Date(2026, 7, 9, 12, 0, 0, 0, time.UTC)
	a.now = func() time.Time { return now }

	token := signJWT(t, jose.RS256, idp.priv, testKeyID, map[string]any{
		"iss": idp.tls.URL, "aud": []string{"cerberus"}, "sub": "jsmith",
		"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(time.Hour).Unix(),
	})
	r := httptest.NewRequest(http.MethodPost, "/sign", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	user, err := a.AuthenticateRequest(r)
	if err != nil {
		t.Fatalf("AuthenticateRequest: %v", err)
	}
	if user.Username != "jsmith" {
		t.Fatalf("username = %q, want %q", user.Username, "jsmith")
	}
}

func TestOIDC_HTTPIssuerHTTPJWKSURIStillWorks(t *testing.T) {
	// newOIDCTestEnv is exactly this: an http issuer advertising an http jwks_uri.
	env := newOIDCTestEnv(t)
	env.mustAuthenticate(t, env.signRS256(t, env.baseClaims()))
}

func TestValidateJWKSURI(t *testing.T) {
	tests := []struct {
		name, issuer, jwksURI string
		wantErr               bool
	}{
		{"https issuer, https jwks", "https://idp.example.com", "https://idp.example.com/jwks", false},
		{"https issuer, other https host", "https://idp.example.com", "https://keys.example.net/jwks", false},
		{"https issuer, http jwks", "https://idp.example.com", "http://idp.example.com/jwks", true},
		{"https issuer, scheme-relative jwks", "https://idp.example.com", "//idp.example.com/jwks", true},
		{"https issuer, relative jwks", "https://idp.example.com", "/jwks", true},
		{"https issuer, other scheme", "https://idp.example.com", "ftp://idp.example.com/jwks", true},
		{"https issuer, hostless https", "https://idp.example.com", "https:///jwks", true},
		{"http issuer, http jwks", "http://127.0.0.1:8080", "http://127.0.0.1:8080/jwks", false},
		{"http issuer, https jwks", "http://127.0.0.1:8080", "https://127.0.0.1:8443/jwks", false},
		{"http issuer, relative jwks", "http://127.0.0.1:8080", "/jwks", true},
		{"empty", "https://idp.example.com", "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateJWKSURI(tc.issuer, tc.jwksURI)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateJWKSURI(%q, %q) = %v, wantErr %v", tc.issuer, tc.jwksURI, err, tc.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), "jwks_uri") {
				t.Fatalf("error %q does not name jwks_uri", err)
			}
		})
	}
}

func TestOIDCClientRedirectPolicy(t *testing.T) {
	var hits atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		n := int(hits.Load())
		if n <= 6 { // an endless-looking chain of https redirects
			http.Redirect(w, r, srv.URL+"/next", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	client := newOIDCHTTPClient(5*time.Second, srv.Client().Transport)
	resp, err := client.Get(srv.URL + "/start")
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("a chain of 6 redirects was followed, want it refused")
	}
	// The initial request plus at most 5 redirects.
	if got := hits.Load(); got != 6 {
		t.Fatalf("server saw %d requests, want 6 (1 + 5 redirects)", got)
	}
}
