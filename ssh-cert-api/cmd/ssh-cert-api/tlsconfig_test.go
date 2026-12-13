package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pkilar/cerberus/keypolicy"
)

// selfSigned returns a localhost certificate for key and its DER bytes.
func selfSigned(t *testing.T, key crypto.Signer) (tls.Certificate, []byte) {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, der
}

// handshake runs serverTLSConfig against client over loopback TCP and
// returns the client's view of the connection.
func handshake(t *testing.T, client *tls.Config) (tls.ConnectionState, error) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert, der := selfSigned(t, key)
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg := serverTLSConfig()
	srvCfg.Certificates = []tls.Certificate{cert}
	client.RootCAs = x509.NewCertPool()
	client.RootCAs.AddCert(leaf)
	client.ServerName = "localhost"

	// Loopback TCP, not net.Pipe: a HelloRetryRequest has both sides writing at
	// once, which an unbuffered pipe deadlocks on.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		_ = tls.Server(c, srvCfg).HandshakeContext(t.Context())
		_ = c.Close()
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	cli := tls.Client(conn, client)
	err = cli.HandshakeContext(t.Context())
	state := cli.ConnectionState()
	_ = conn.Close()
	<-done
	return state, err
}

// TestHTTPSServer_Serves starts newHTTPSServer the way main does, through
// ServeTLS with the certificate and key in files, and makes a request over
// TLS 1.3 and over TLS 1.2 from a client that also offers HTTP/2. net/http's
// HTTP/2 setup refuses a TLS 1.2 suite list without AES-128-GCM (RFC 9113
// section 9.2.2 makes it mandatory) and CNSA 1.0 rules that suite out, so the
// server has to speak HTTP/1.1 only: with HTTP/2 left on, ServeTLS returns that
// error and the API never starts.
func TestHTTPSServer_Serves(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, der := selfSigned(t, key)
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	srv := newHTTPSServer("", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() {
		err := srv.ServeTLS(ln, certFile, keyFile)
		_ = ln.Close() // a server that fails to start must not leave clients waiting
		served <- err
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		if err := <-served; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("ServeTLS: %v", err)
		}
	})
	url := "https://" + ln.Addr().String() + "/"

	for _, tc := range []struct {
		name       string
		maxVersion uint16
		version    uint16
	}{
		{"TLS 1.3", 0, tls.VersionTLS13},
		{"TLS 1.2", tls.VersionTLS12, tls.VersionTLS12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool := x509.NewCertPool()
			pool.AddCert(leaf)
			tr := &http.Transport{
				TLSClientConfig: &tls.Config{
					RootCAs:    pool,
					ServerName: "localhost",
					MaxVersion: tc.maxVersion,
				},
				ForceAttemptHTTP2: true,
			}
			defer tr.CloseIdleConnections()
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Do(req)
			if err != nil {
				t.Fatalf("GET: %v", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusNoContent)
			}
			if resp.TLS == nil {
				t.Fatal("response has no TLS state")
			}
			if resp.TLS.Version != tc.version {
				t.Errorf("TLS version = %s, want %s", tls.VersionName(resp.TLS.Version), tls.VersionName(tc.version))
			}
			if got := resp.TLS.NegotiatedProtocol; got != "http/1.1" {
				t.Errorf("ALPN protocol = %q, want %q", got, "http/1.1")
			}
			if resp.ProtoMajor != 1 {
				t.Errorf("protocol = %s, want HTTP/1.1", resp.Proto)
			}
			if tc.version == tls.VersionTLS12 && resp.TLS.CipherSuite != tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 {
				t.Errorf("cipher suite = %s, want %s", tls.CipherSuiteName(resp.TLS.CipherSuite),
					tls.CipherSuiteName(tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384))
			}
		})
	}
}

// TestServerTLSConfig_KeyExchange: TLS 1.3 key exchange is the CNSA set the
// NSA advisory asks for, a hybrid post-quantum exchange (RFC 10024) with
// ML-KEM-1024, or P-384 for clients without one. X25519, P-256 and the
// ML-KEM-768 hybrids are not offered.
func TestServerTLSConfig_KeyExchange(t *testing.T) {
	tests := []struct {
		name   string
		curves []tls.CurveID // nil == Go's default client
		want   tls.CurveID   // 0 == handshake must fail
	}{
		{"default client gets the PQ hybrid", nil, tls.SecP384r1MLKEM1024},
		{"P-384 only", []tls.CurveID{tls.CurveP384}, tls.CurveP384},
		{"SecP384r1MLKEM1024 only", []tls.CurveID{tls.SecP384r1MLKEM1024}, tls.SecP384r1MLKEM1024},
		{"X25519 refused", []tls.CurveID{tls.X25519}, 0},
		{"P-256 refused", []tls.CurveID{tls.CurveP256}, 0},
		{"X25519MLKEM768 refused", []tls.CurveID{tls.X25519MLKEM768}, 0},
		{"SecP256r1MLKEM768 refused", []tls.CurveID{tls.SecP256r1MLKEM768}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state, err := handshake(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: tt.curves})
			if tt.want == 0 {
				if err == nil {
					t.Fatalf("handshake succeeded with %v, want a refusal", state.CurveID)
				}
				return
			}
			if err != nil {
				t.Fatalf("handshake: %v", err)
			}
			if state.CurveID != tt.want {
				t.Errorf("negotiated %v, want %v", state.CurveID, tt.want)
			}
		})
	}
}

// TestServerTLSConfig_TLS12: TLS 1.2 stays for clients that cannot do 1.3, on
// the CNSA 1.0 terms: ECDHE over P-384 and AES-256-GCM with SHA-384 only.
func TestServerTLSConfig_TLS12(t *testing.T) {
	tests := []struct {
		name    string
		suites  []uint16 // nil == Go's default list
		curves  []tls.CurveID
		wantOK  bool
		wantCS  uint16
		wantKEX tls.CurveID
	}{
		{"default client", nil, nil, true, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.CurveP384},
		{"AES-128-GCM refused", []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}, nil, false, 0, 0},
		{"ChaCha20 refused", []uint16{tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256}, nil, false, 0, 0},
		{"P-256 ECDHE refused", nil, []tls.CurveID{tls.CurveP256}, false, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state, err := handshake(t, &tls.Config{
				MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
				CipherSuites: tt.suites, CurvePreferences: tt.curves,
			})
			if !tt.wantOK {
				if err == nil {
					t.Fatalf("handshake succeeded with %s/%v, want a refusal",
						tls.CipherSuiteName(state.CipherSuite), state.CurveID)
				}
				return
			}
			if err != nil {
				t.Fatalf("handshake: %v", err)
			}
			if state.CipherSuite != tt.wantCS || state.CurveID != tt.wantKEX {
				t.Errorf("negotiated %s/%v, want %s/%v", tls.CipherSuiteName(state.CipherSuite), state.CurveID,
					tls.CipherSuiteName(tt.wantCS), tt.wantKEX)
			}
		})
	}
}

// TestCheckTLSCertKey: the API warns at startup when its certificate's key is
// outside CNSA 1.0. The certificate is the operator's, so this is a warning,
// never a refusal.
func TestCheckTLSCertKey(t *testing.T) {
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsa2048, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	tests := []struct {
		name    string
		key     crypto.Signer
		refused string // NotApprovedError.Key; empty == approved
	}{
		{"ecdsa-p384", p384, ""},
		{"ecdsa-p256", p256, "ECDSA P-256"},
		{"rsa-2048", rsa2048, "RSA-2048"},
		{"ed25519", edKey, "Ed25519"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, der := selfSigned(t, tt.key)
			path := filepath.Join(t.TempDir(), "cert.pem")
			if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
				t.Fatal(err)
			}
			err := checkTLSCertKey(path)
			if tt.refused == "" {
				if err != nil {
					t.Fatalf("checkTLSCertKey = %v, want nil", err)
				}
				return
			}
			nae, ok := errors.AsType[*keypolicy.NotApprovedError](err)
			if !ok || nae.Key != tt.refused {
				t.Fatalf("checkTLSCertKey = %v, want NotApprovedError{Key: %q}", err, tt.refused)
			}
		})
	}
	t.Run("unreadable file is not a policy verdict", func(t *testing.T) {
		err := checkTLSCertKey(filepath.Join(t.TempDir(), "missing.pem"))
		if err == nil {
			t.Fatal("checkTLSCertKey(missing) = nil, want an error")
		}
		if _, ok := errors.AsType[*keypolicy.NotApprovedError](err); ok {
			t.Errorf("a missing file was reported as an unapproved key: %v", err)
		}
	})
}

// TestCheckTLSKeyPerms verifies the TLS private key is held to the same rule as
// the keytab: owner-only (0600 or 0400). A group- or world-readable key is a
// startup refusal naming the path and the accepted modes.
func TestCheckTLSKeyPerms(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		mode    os.FileMode
		refused bool
	}{
		{0o600, false},
		{0o400, false},
		{0o640, true},
		{0o644, true},
		{0o604, true},
		{0o660, true},
	} {
		t.Run(tc.mode.String(), func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "key.pem")
			if err := os.WriteFile(path, []byte("not a real key"), 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			if err := os.Chmod(path, tc.mode); err != nil {
				t.Fatalf("Chmod: %v", err)
			}
			err := checkTLSKeyPerms(path)
			if !tc.refused {
				if err != nil {
					t.Fatalf("mode %#o: checkTLSKeyPerms = %v, want nil", tc.mode, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("mode %#o: checkTLSKeyPerms = nil, want a refusal", tc.mode)
			}
			for _, want := range []string{path, "0600", "0400"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("mode %#o: error %q does not mention %q", tc.mode, err, want)
				}
			}
		})
	}

	t.Run("missing file", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "absent.pem")
		err := checkTLSKeyPerms(path)
		if err == nil || !strings.Contains(err.Error(), path) {
			t.Fatalf("checkTLSKeyPerms(missing) = %v, want an error naming %s", err, path)
		}
	})
}
