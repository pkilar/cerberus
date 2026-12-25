package ldap

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pkilar/cerberus/ssh-cert-api/internal/config"
)

const testBindPassword = "s3cret-bind-password"

// testCA is a throwaway certificate authority with one server certificate for
// 127.0.0.1.
type testCA struct {
	pemBytes []byte
	leaf     tls.Certificate
}

func newTestCA(t *testing.T) testCA {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		return key
	}
	create := func(tmpl, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) []byte {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
		if err != nil {
			t.Fatalf("create certificate: %v", err)
		}
		return der
	}

	caKey, leafKey := newKey(), newKey()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ldap test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER := create(caTmpl, caTmpl, &caKey.PublicKey, caKey)
	leafDER := create(&x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "ldap test server"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, caTmpl, &leafKey.PublicKey, caKey)

	return testCA{
		pemBytes: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		leaf:     tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey},
	}
}

func writeTestFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

// serveOnce accepts one loopback connection and runs handle on it. The returned
// wait function blocks until handle is done.
func serveOnce(t *testing.T, handle func(net.Conn)) (port int, wait func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		handle(c)
	}()
	wait = func() { <-done }
	t.Cleanup(func() {
		_ = ln.Close()
		wait()
	})
	return ln.Addr().(*net.TCPAddr).Port, wait
}

// answerLDAP replies success to every bind and search until the peer goes away.
func answerLDAP(r *bufio.Reader, w io.Writer) {
	for {
		_, msg, err := readBER(r)
		if err != nil {
			return
		}
		_, id, rest, ok := splitBER(msg)
		if !ok {
			return
		}
		op, _, _, ok := splitBER(rest)
		if !ok {
			return
		}
		var reply byte
		switch op {
		case 0x60: // BindRequest
			reply = 0x61
		case 0x63: // SearchRequest
			reply = 0x65
		default:
			return
		}
		if _, err := w.Write(ldapMessage(id, berTLV(reply, berEnum(0), berOctets(""), berOctets("")))); err != nil {
			return
		}
	}
}

// answerStartTLS reads the StartTLS extended request and replies with code.
func answerStartTLS(r *bufio.Reader, w io.Writer, code int) bool {
	_, msg, err := readBER(r)
	if err != nil {
		return false
	}
	_, id, rest, ok := splitBER(msg)
	if !ok {
		return false
	}
	if op, _, _, ok := splitBER(rest); !ok || op != 0x77 { // ExtendedRequest
		return false
	}
	_, err = w.Write(ldapMessage(id, berTLV(0x78, berEnum(code), berOctets(""), berOctets(""))))
	return err == nil
}

func simpleBindBackend(t *testing.T) config.LDAPBackend {
	t.Helper()
	b := stubBackend("")
	b.Bind = config.LDAPBind{
		Method:       config.LDAPBindSimple,
		DN:           "cn=svc,dc=example,dc=test",
		PasswordFile: writeTestFile(t, "ldap.pw", []byte(testBindPassword+"\n")),
	}
	return b
}

func newSecureTestClient(t *testing.T, b config.LDAPBackend) *client {
	t.Helper()
	cl, err := NewClient(b, "", nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = cl.Close() })
	return cl.(*client)
}

// A starttls backend must never put the bind password on a connection that was
// not upgraded, whether the server refuses StartTLS or breaks the handshake.
func TestStartTLS_NoBindWithoutUpgrade(t *testing.T) {
	ca := newTestCA(t)
	caFile := writeTestFile(t, "ca.pem", ca.pemBytes)

	tests := []struct {
		name    string
		code    int    // StartTLS result code
		tls     bool   // complete the handshake
		wantErr string // "" means the connect must succeed
	}{
		{name: "upgraded", code: 0, tls: true},
		{name: "refused", code: 2, wantErr: "Protocol Error"},
		{name: "handshake fails", code: 0, wantErr: "TLS handshake failed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var cleartext, protected bytes.Buffer // what the server received
			port, wait := serveOnce(t, func(c net.Conn) {
				r := bufio.NewReader(io.TeeReader(c, &cleartext))
				if !answerStartTLS(r, c, tc.code) {
					return
				}
				switch {
				case tc.tls:
					s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{ca.leaf}, MinVersion: tls.VersionTLS12})
					answerLDAP(bufio.NewReader(io.TeeReader(s, &protected)), s)
				case tc.code == 0:
					// Wait for the ClientHello, then answer with something that is not TLS.
					if _, err := r.ReadByte(); err != nil {
						return
					}
					_, _ = c.Write([]byte("this is not a TLS record"))
					if tcp, ok := c.(*net.TCPConn); ok {
						_ = tcp.CloseWrite()
					}
					_, _ = io.Copy(io.Discard, r)
				default:
					// A client that carries on in cleartext gets a working directory.
					answerLDAP(r, c)
				}
			})

			b := simpleBindBackend(t)
			b.URL = ""
			b.SRV = &config.LDAPSRV{Domain: "127.0.0.1", Service: "ldap", Proto: "tcp", CacheTTL: time.Minute}
			b.TLSMode = config.LDAPTLSModeStartTLS
			b.TLS.CAFile = caFile
			c := newSecureTestClient(t, b)
			c.resolver = &fakeSRVResolver{recs: []*net.SRV{{Target: "127.0.0.1.", Port: uint16(port)}}}

			err := c.HealthCheck(t.Context())
			_ = c.Close()
			wait()

			if bytes.Contains(cleartext.Bytes(), []byte(testBindPassword)) {
				t.Error("server received the bind password in cleartext")
			}
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("HealthCheck over StartTLS: %v", err)
				}
				if !bytes.Contains(protected.Bytes(), []byte(testBindPassword)) {
					t.Error("server did not receive the bind over TLS")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "starttls:") || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("HealthCheck error = %v, want a starttls error containing %q", err, tc.wantErr)
			}
		})
	}
}

// ca_file is a pin: only a directory certificate issued by that CA is accepted,
// so no other authority can vouch for an impostor.
func TestCAFile_PinsDirectoryCA(t *testing.T) {
	pinned, other := newTestCA(t), newTestCA(t)
	caFile := writeTestFile(t, "ca.pem", pinned.pemBytes)

	tests := []struct {
		name    string
		server  testCA
		wantErr string
	}{
		{name: "configured CA", server: pinned},
		{name: "different CA", server: other, wantErr: "certificate signed by unknown authority"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			port, _ := serveOnce(t, func(c net.Conn) {
				s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{tc.server.leaf}, MinVersion: tls.VersionTLS12})
				answerLDAP(bufio.NewReader(s), s)
			})
			b := simpleBindBackend(t)
			b.URL = "ldaps://127.0.0.1:" + strconv.Itoa(port)
			b.TLS.CAFile = caFile
			c := newSecureTestClient(t, b)

			err := c.HealthCheck(t.Context())
			_ = c.Close()

			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("HealthCheck: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("HealthCheck error = %v, want one containing %q", err, tc.wantErr)
			}
		})
	}
}

// The TLS settings decide which server the bind credentials are sent to, and a
// ca_file that cannot be used must stop startup rather than widen the trust.
func TestBuildTLSConfig(t *testing.T) {
	ca := newTestCA(t)
	backend := config.LDAPBackend{URL: "ldaps://dc1.example.test"}
	backend.TLS.CAFile = writeTestFile(t, "ca.pem", ca.pemBytes)

	cfg, err := buildTLSConfig(backend)
	if err != nil {
		t.Fatalf("buildTLSConfig: %v", err)
	}
	if cfg.RootCAs == nil {
		t.Fatal("RootCAs is nil, want the ca_file pool")
	}
	want := x509.NewCertPool()
	want.AppendCertsFromPEM(ca.pemBytes)
	if !cfg.RootCAs.Equal(want) {
		t.Error("RootCAs does not hold exactly the ca_file certificate")
	}
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Errorf("MinVersion = %#x, want TLS 1.2", cfg.MinVersion)
	}
	if cfg.InsecureSkipVerify {
		t.Error("InsecureSkipVerify is set without being configured")
	}
	if cfg.ServerName != "" {
		t.Errorf("base ServerName = %q, want it left for the dialed target", cfg.ServerName)
	}
	c := &client{tlsBase: cfg}
	if got := c.tlsFor(target{host: "dc2.example.test", port: 636}).ServerName; got != "dc2.example.test" {
		t.Errorf("per-target ServerName = %q, want the dialed host", got)
	}

	t.Run("unreadable ca_file", func(t *testing.T) {
		b := backend
		b.TLS.CAFile = filepath.Join(t.TempDir(), "missing.pem")
		if _, err := buildTLSConfig(b); !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "read ldap ca_file") {
			t.Fatalf("error = %v, want a ca_file read error", err)
		}
	})
	t.Run("no certificates", func(t *testing.T) {
		b := backend
		b.TLS.CAFile = writeTestFile(t, "junk.pem", []byte("not a certificate\n"))
		if _, err := buildTLSConfig(b); err == nil || !strings.Contains(err.Error(), "no certificates loaded") {
			t.Fatalf("error = %v, want the no-certificates error", err)
		}
	})
}

// A bind password that other local accounts can read is compromised, so the
// client refuses to start with it.
func TestNewClient_PasswordFilePermissions(t *testing.T) {
	tests := []struct {
		mode    fs.FileMode
		refused bool
	}{
		{mode: 0o600},
		{mode: 0o400},
		{mode: 0o640, refused: true},
		{mode: 0o604, refused: true},
		{mode: 0o620, refused: true},
		{mode: 0o644, refused: true},
	}
	for _, tc := range tests {
		t.Run(tc.mode.String(), func(t *testing.T) {
			b := simpleBindBackend(t)
			b.URL = "ldaps://127.0.0.1:636"
			if err := os.Chmod(b.Bind.PasswordFile, tc.mode); err != nil {
				t.Fatalf("chmod: %v", err)
			}

			cl, err := NewClient(b, "", nil)

			if !tc.refused {
				if err != nil {
					t.Fatalf("NewClient: %v", err)
				}
				_ = cl.Close()
				return
			}
			if err == nil || !strings.Contains(err.Error(), "ldap password file validation failed") ||
				!strings.Contains(err.Error(), "has insecure permissions") {
				t.Fatalf("NewClient error = %v, want the permission refusal", err)
			}
		})
	}

	t.Run("missing file", func(t *testing.T) {
		b := simpleBindBackend(t)
		b.URL = "ldaps://127.0.0.1:636"
		b.Bind.PasswordFile = filepath.Join(t.TempDir(), "missing.pw")
		_, err := NewClient(b, "", nil)
		if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "failed to stat ldap password file") {
			t.Fatalf("NewClient error = %v, want the stat error", err)
		}
	})
}
