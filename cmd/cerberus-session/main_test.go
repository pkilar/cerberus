package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestRenewalOptInRequiresBothEmptyFlags(t *testing.T) {
	for _, tc := range []struct {
		flags map[string]string
		want  bool
	}{
		{nil, false}, {map[string]string{"permit-session-renewal@cerberus": ""}, false},
		{map[string]string{"permit-session-renewal@cerberus": "", "terminate-on-cert-expiry@cerberus": ""}, true},
		{map[string]string{"permit-session-renewal@cerberus": "yes", "terminate-on-cert-expiry@cerberus": ""}, false},
	} {
		if got := renewable(&ssh.Certificate{CertType: ssh.UserCert, ValidBefore: 12345, Permissions: ssh.Permissions{Extensions: tc.flags}}); got != tc.want {
			t.Fatalf("flags %v: %v", tc.flags, got)
		}
	}
}
func TestRejectArbitrarySigningAndWrongSerial(t *testing.T) {
	b := bridge{original: &ssh.Certificate{Serial: 12}}
	for _, r := range []request{{Serial: 13, Challenge: append([]byte(challengePrefix), make([]byte, 32)...)}, {Serial: 12, Challenge: []byte("arbitrary SSH signature")}, {Serial: 12, Challenge: []byte(challengePrefix)}} {
		if out := b.renew(context.Background(), r); out.Error == "" || out.Signature != nil {
			t.Fatal("unsafe signing request accepted")
		}
	}
}
func TestMatchingOriginalPrivateKey(t *testing.T) {
	_, k, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	s, e := ssh.NewSignerFromKey(k)
	if e != nil {
		t.Fatal(e)
	}
	// Without a key file or agent the helper fails closed, rather than choosing another identity.
	t.Setenv("SSH_AUTH_SOCK", t.TempDir()+"/missing")
	if _, _, e = matchingSigner(t.TempDir()+"/missing", s.PublicKey()); e == nil {
		t.Fatal("missing original key accepted")
	}
	challenge := append([]byte(challengePrefix), bytes.Repeat([]byte{1}, 32)...)
	sig, e := s.Sign(rand.Reader, challenge)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.PublicKey().Verify(challenge, sig); e != nil {
		t.Fatal(e)
	}
}

func TestRenewalUsesPinnedKeyAndPrivateOutput(t *testing.T) {
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(private)
	_, caPrivate, _ := ed25519.GenerateKey(rand.Reader)
	ca, _ := ssh.NewSignerFromKey(caPrivate)
	cert := &ssh.Certificate{Key: signer.PublicKey(), KeyId: "original-user", Serial: 7, CertType: ssh.UserCert, ValidPrincipals: []string{"original-user"}, ValidBefore: uint64(time.Now().Add(time.Hour).Unix()), Permissions: ssh.Permissions{Extensions: map[string]string{"permit-session-renewal@cerberus": "", "terminate-on-cert-expiry@cerberus": ""}}}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	fresh := *cert
	fresh.Serial = 8
	if err := fresh.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	source := dir + "/source.pub"
	if err := os.WriteFile(source, ssh.MarshalAuthorizedKey(&fresh), 0600); err != nil {
		t.Fatal(err)
	}
	script := dir + "/cssh.sh"
	if err := os.WriteFile(script, []byte(`cssh() { [ "$1" = --force ] && [ "$2" = --sign-only ] || return 2; cp "$TEST_CERT" "$CSSH_CERT_OUTPUT"; }`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_CERT", source)
	b := bridge{original: cert, signer: signer, script: script, principals: "root-ro", dir: dir}
	challenge := append([]byte(challengePrefix), bytes.Repeat([]byte{42}, 32)...)
	out := b.renew(context.Background(), request{Serial: 7, Challenge: challenge})
	if out.Error != "" {
		t.Fatal(out.Error)
	}
	if err := signer.PublicKey().Verify(challenge, out.Signature); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal([]byte(out.Certificate), ssh.MarshalAuthorizedKey(&fresh)) {
		t.Fatal("wrong certificate returned")
	}
	fresh.KeyId = "other-user"
	if err := fresh.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(source, ssh.MarshalAuthorizedKey(&fresh), 0600)
	challenge[len(challenge)-1]++
	if out = b.renew(context.Background(), request{Serial: 7, Challenge: challenge}); out.Error == "" {
		t.Fatal("changed identity accepted")
	}
}

func TestSSHBridgeArgumentsAndCleanup(t *testing.T) {
	for _, opted := range []bool{false, true} {
		t.Run(fmt.Sprint(opted), func(t *testing.T) {
			dir := t.TempDir()
			_, private, _ := ed25519.GenerateKey(rand.Reader)
			signer, _ := ssh.NewSignerFromKey(private)
			key := dir + "/identity"
			block, err := ssh.MarshalPrivateKey(private, "")
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(key, pem.EncodeToMemory(block), 0600); err != nil {
				t.Fatal(err)
			}
			cert := &ssh.Certificate{Key: signer.PublicKey(), KeyId: "user", Serial: 21, CertType: ssh.UserCert, ValidPrincipals: []string{"user"}, ValidBefore: uint64(time.Now().Add(time.Hour).Unix())}
			if opted {
				cert.Extensions = map[string]string{"permit-session-renewal@cerberus": "", "terminate-on-cert-expiry@cerberus": "", "permit-port-forwarding": ""}
			}
			if err = cert.SignCert(rand.Reader, signer); err != nil {
				t.Fatal(err)
			}
			certPath := dir + "/cert.pub"
			os.WriteFile(certPath, ssh.MarshalAuthorizedKey(cert), 0600)
			mock := `#!/bin/sh
printf '%s\n' "$@" > "$TEST_SSH_ARGS"
for arg do case "$arg" in CertificateFile=*) cp "${arg#CertificateFile=}" "$TEST_SSH_CERT";; esac; done
exit 23
`
			os.WriteFile(dir+"/ssh", []byte(mock), 0700)
			t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
			t.Setenv("TEST_SSH_ARGS", dir+"/args")
			t.Setenv("TEST_SSH_CERT", dir+"/usedcert")
			old := os.Args
			os.Args = []string{"cerberus-session", "--cert", certPath, "--key", key, "--pubkey", key + ".pub", "--principals", "root-ro", "--", "host"}
			defer func() { os.Args = old }()
			err = run()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 23 {
				t.Fatalf("exit status %v", err)
			}
			raw, _ := os.ReadFile(dir + "/args")
			args := string(raw)
			if opted {
				for _, want := range []string{"-R\n/tmp/cerberus-renew-", "SetEnv=CERBERUS_RENEW_SOCKET=", "ControlMaster=no", "ControlPath=none", "ExitOnForwardFailure=yes"} {
					if !strings.Contains(args, want) {
						t.Fatalf("missing %s in %s", want, args)
					}
				}
				for _, arg := range strings.Split(args, "\n") {
					if strings.HasPrefix(arg, "CertificateFile=") {
						if _, err = os.Stat(strings.TrimPrefix(arg, "CertificateFile=")); !os.IsNotExist(err) {
							t.Fatal("pinned certificate not cleaned")
						}
					}
				}
			} else if strings.Contains(args, "SetEnv=") || strings.Contains(args, "-R\n") {
				t.Fatal("nonrenewable cert starts forwarding")
			}
			used, _ := os.ReadFile(dir + "/usedcert")
			if !bytes.Equal(used, ssh.MarshalAuthorizedKey(cert)) {
				t.Fatal("login certificate not pinned")
			}
		})
	}
}

func TestCanceledRenewalKillsDescendants(t *testing.T) {
	dir := t.TempDir()
	script := dir + "/cssh.sh"
	// A descendant waits, then tries to overwrite the private output. Cancellation
	// must kill the process group before that write can occur.
	source := `cssh() { (sleep 0.3; printf leaked > "$TEST_CHILD_OUTPUT") & wait; }`
	if err := os.WriteFile(script, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_CHILD_OUTPUT", dir+"/leaked")
	b := bridge{original: &ssh.Certificate{Serial: 9}, script: script, dir: dir}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	r := request{Serial: 9, Challenge: append([]byte(challengePrefix), make([]byte, 32)...)}
	if result := b.renew(ctx, r); result.Error == "" {
		t.Fatal("canceled signing accepted")
	}
	time.Sleep(400 * time.Millisecond)
	if _, err := os.Stat(dir + "/leaked"); !os.IsNotExist(err) {
		t.Fatal("signing descendant survived cancellation")
	}

}

func TestReplayHistoryDoesNotLimitRenewalAttempts(t *testing.T) {
	dir := t.TempDir()
	script := dir + "/cssh.sh"
	if err := os.WriteFile(script, []byte("cssh() { return 1; }\n"), 0600); err != nil {
		t.Fatal(err)
	}
	b := bridge{original: &ssh.Certificate{Serial: 4}, script: script, dir: dir}
	challenge := append([]byte(challengePrefix), make([]byte, 32)...)
	for i := 0; i < 140; i++ {
		challenge[len(challenge)-1] = byte(i)
		result := b.renew(context.Background(), request{Serial: 4, Challenge: challenge})
		if result.Error != "local certificate authentication failed" {
			t.Fatalf("attempt %d: %s", i, result.Error)
		}
	}
	if len(b.seen) != 128 || len(b.recent) != 128 {
		t.Fatalf("unbounded history %d/%d", len(b.seen), len(b.recent))
	}
	if result := b.renew(context.Background(), request{Serial: 4, Challenge: challenge}); result.Error != "challenge already used" {
		t.Fatalf("recent replay: %s", result.Error)
	}
	challenge[len(challenge)-1] = 0
	if result := b.renew(context.Background(), request{Serial: 4, Challenge: challenge}); result.Error != "local certificate authentication failed" {
		t.Fatalf("evicted replay: %s", result.Error)
	}
}

// renewWithChange runs one renewal against a stub cssh that returns a certificate
// built from the original by mutate, signed by the same CA with a new serial.
// Everything but what mutate changes is identical to the original, so a refusal
// can only come from that change.
func renewWithChange(t *testing.T, mutate func(*ssh.Certificate)) response {
	t.Helper()
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(private)
	return renewWith(t, signer, mutate, nil)
}

// renewWith is renewWithChange for a chosen original key. after, if set, runs on
// the renewed certificate once it is signed, to damage the signed form.
func renewWith(t *testing.T, signer ssh.Signer, mutate, after func(*ssh.Certificate)) response {
	t.Helper()
	_, caPrivate, _ := ed25519.GenerateKey(rand.Reader)
	ca, _ := ssh.NewSignerFromKey(caPrivate)
	original := &ssh.Certificate{
		Key: signer.PublicKey(), KeyId: "user", Serial: 7, CertType: ssh.UserCert,
		ValidPrincipals: []string{"alice", "bob"},
		ValidBefore:     uint64(time.Now().Add(time.Hour).Unix()),
		Permissions: ssh.Permissions{
			CriticalOptions: map[string]string{"source-address": "10.0.0.0/8", "force-command": "/bin/true"},
			Extensions: map[string]string{
				"permit-session-renewal@cerberus": "", "terminate-on-cert-expiry@cerberus": "", "permit-pty": "",
			},
		},
	}
	if err := original.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}

	fresh := *original
	fresh.Serial = 8
	fresh.ValidPrincipals = slices.Clone(original.ValidPrincipals)
	fresh.CriticalOptions = maps.Clone(original.CriticalOptions)
	fresh.Extensions = maps.Clone(original.Extensions)
	mutate(&fresh)
	if err := fresh.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	if after != nil {
		after(&fresh)
	}

	dir := t.TempDir()
	source := dir + "/source.pub"
	if err := os.WriteFile(source, ssh.MarshalAuthorizedKey(&fresh), 0600); err != nil {
		t.Fatal(err)
	}
	script := dir + "/cssh.sh"
	if err := os.WriteFile(script, []byte(`cssh() { cp "$TEST_CERT" "$CSSH_CERT_OUTPUT"; }`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_CERT", source)
	b := bridge{original: original, signer: signer, script: script, principals: "alice", dir: dir}
	challenge := append([]byte(challengePrefix), bytes.Repeat([]byte{9}, 32)...)
	return b.renew(context.Background(), request{Serial: 7, Challenge: challenge})
}

func TestRenewalRefusesChangedPolicy(t *testing.T) {
	for _, tc := range []struct {
		name      string
		mutate    func(*ssh.Certificate)
		wantField string
	}{
		{"principal added", func(c *ssh.Certificate) { c.ValidPrincipals = append(c.ValidPrincipals, "root") }, "principals"},
		{"principal removed", func(c *ssh.Certificate) { c.ValidPrincipals = c.ValidPrincipals[:1] }, "principals"},
		{"principal remapped", func(c *ssh.Certificate) { c.ValidPrincipals[1] = "root" }, "principals"},
		{"critical option value changed", func(c *ssh.Certificate) { c.CriticalOptions["source-address"] = "0.0.0.0/0" }, "critical_options"},
		{"critical option dropped", func(c *ssh.Certificate) { delete(c.CriticalOptions, "force-command") }, "critical_options"},
		{"critical option added", func(c *ssh.Certificate) { c.CriticalOptions["verify-required"] = "" }, "critical_options"},
		{"extension dropped", func(c *ssh.Certificate) { delete(c.Extensions, "permit-pty") }, "extensions"},
		{"extension added", func(c *ssh.Certificate) { c.Extensions["permit-port-forwarding"] = "" }, "extensions"},
		{"extension value changed", func(c *ssh.Certificate) { c.Extensions["permit-pty"] = "x" }, "extensions"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLogs(t)
			out := renewWithChange(t, tc.mutate)
			if out.Error != "renewed certificate changed identity or policy" {
				t.Fatalf("error = %q, want the generic policy-change refusal", out.Error)
			}
			if out.Certificate != "" || out.Signature != nil {
				t.Fatal("refused renewal still returned a certificate or signature")
			}
			if got := logs.String(); !strings.Contains(got, "session.renew.policy_changed") || !strings.Contains(got, "field="+tc.wantField) {
				t.Fatalf("log does not name the differing field %q: %s", tc.wantField, got)
			}
		})
	}
}

func rsaSigner(t *testing.T) ssh.Signer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// algorithmlessSigner hides everything but ssh.Signer, as a signer without
// signature-algorithm selection would.
type algorithmlessSigner struct{ ssh.Signer }

func TestRenewalProofForRSAKeyIsSHA512(t *testing.T) {
	signer := rsaSigner(t)
	for _, tc := range []struct {
		name   string
		signer ssh.Signer
	}{
		{"plain key", signer},
		{"certificate-backed", func() ssh.Signer {
			ca, _ := ssh.NewSignerFromKey(mustEd25519(t))
			cert := &ssh.Certificate{Key: signer.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"u"}, ValidBefore: ssh.CertTimeInfinity}
			if err := cert.SignCert(rand.Reader, ca); err != nil {
				t.Fatal(err)
			}
			s, err := ssh.NewCertSigner(cert, signer)
			if err != nil {
				t.Fatal(err)
			}
			return s
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			challenge := append([]byte(challengePrefix), bytes.Repeat([]byte{5}, 32)...)
			sig, err := proofSignature(tc.signer, challenge)
			if err != nil {
				t.Fatal(err)
			}
			if sig.Format != ssh.KeyAlgoRSASHA512 {
				t.Fatalf("signature format = %q, want %q", sig.Format, ssh.KeyAlgoRSASHA512)
			}
			if err := signer.PublicKey().Verify(challenge, sig); err != nil {
				t.Fatalf("proof does not verify: %v", err)
			}
		})
	}
}

func TestRenewalProofSignatureFormatThroughRenew(t *testing.T) {
	out := renewWith(t, rsaSigner(t), func(*ssh.Certificate) {}, nil)
	if out.Error != "" || out.Signature == nil {
		t.Fatalf("RSA renewal refused: %+v", out)
	}
	if out.Signature.Format != ssh.KeyAlgoRSASHA512 {
		t.Fatalf("proof signature format = %q, want %q", out.Signature.Format, ssh.KeyAlgoRSASHA512)
	}
}

func TestRenewalProofRefusesRSASignerWithoutAlgorithmSupport(t *testing.T) {
	out := renewWith(t, algorithmlessSigner{rsaSigner(t)}, func(*ssh.Certificate) {}, nil)
	if out.Error != "original key could not sign renewal proof" {
		t.Fatalf("error = %q, want the proof refusal", out.Error)
	}
	if out.Signature != nil || out.Certificate != "" {
		t.Fatalf("refused renewal still returned data: %+v", out)
	}
}

func TestRenewalProofForECDSAKeyIsUnchanged(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	// A signer without algorithm selection is fine for a key that has no choice to make.
	challenge := append([]byte(challengePrefix), bytes.Repeat([]byte{6}, 32)...)
	sig, err := proofSignature(algorithmlessSigner{signer}, challenge)
	if err != nil {
		t.Fatal(err)
	}
	if sig.Format != ssh.KeyAlgoECDSA384 {
		t.Fatalf("signature format = %q, want %q", sig.Format, ssh.KeyAlgoECDSA384)
	}
	if err := signer.PublicKey().Verify(challenge, sig); err != nil {
		t.Fatal(err)
	}
}

func mustEd25519(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestRenewalRefusesInvalidCertificate: the renewed certificate is vouched for by
// its CA signature and its validity window, not only by matching the original.
func TestRenewalRefusesInvalidCertificate(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name   string
		mutate func(*ssh.Certificate)
		after  func(*ssh.Certificate)
		reason string
	}{
		{"corrupted signature", nil, func(c *ssh.Certificate) { c.Signature.Blob[0] ^= 0xff }, "does not verify"},
		{"expired", func(c *ssh.Certificate) {
			c.ValidAfter, c.ValidBefore = uint64(now.Add(-2*time.Hour).Unix()), uint64(now.Add(-time.Hour).Unix())
		}, nil, "expired"},
		{"not yet valid", func(c *ssh.Certificate) {
			c.ValidAfter, c.ValidBefore = uint64(now.Add(time.Hour).Unix()), uint64(now.Add(2*time.Hour).Unix())
		}, nil, "not yet valid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLogs(t)
			_, private, _ := ed25519.GenerateKey(rand.Reader)
			signer, _ := ssh.NewSignerFromKey(private)
			mutate := tc.mutate
			if mutate == nil {
				mutate = func(*ssh.Certificate) {}
			}
			out := renewWith(t, signer, mutate, tc.after)
			if out.Error != "renewed certificate changed identity or policy" {
				t.Fatalf("error = %q, want the generic refusal", out.Error)
			}
			if out.Certificate != "" || out.Signature != nil {
				t.Fatal("refused renewal still returned a certificate or signature")
			}
			if got := logs.String(); !strings.Contains(got, "session.renew.invalid_cert") || !strings.Contains(got, tc.reason) {
				t.Fatalf("log does not carry session.renew.invalid_cert and %q: %s", tc.reason, got)
			}
		})
	}
}

func TestRenewalAcceptsSamePolicy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*ssh.Certificate)
	}{
		{"identical", func(*ssh.Certificate) {}},
		{"principals reordered", func(c *ssh.Certificate) { slices.Reverse(c.ValidPrincipals) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if out := renewWithChange(t, tc.mutate); out.Error != "" || out.Certificate == "" || out.Signature == nil {
				t.Fatalf("same-policy renewal refused: %+v", out)
			}
		})
	}
}

// captureLogs routes the default slog logger into a buffer for the test.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &buf
}

func TestRunRefusesRelativeScriptPath(t *testing.T) {
	for _, script := range []string{"cssh.sh", "./cssh.sh", "../cssh.sh", "profile.d/cssh.sh", ""} {
		t.Run(script, func(t *testing.T) {
			dir := t.TempDir()
			// Anything that ran ssh, or sourced the script, would leave a marker.
			for name, body := range map[string]string{
				"ssh":     "#!/bin/sh\n: > \"$TEST_MARKER\"\n",
				"cssh.sh": ": > \"$TEST_MARKER\"\n",
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0700); err != nil {
					t.Fatal(err)
				}
			}
			marker := filepath.Join(dir, "marker")
			t.Chdir(dir)
			t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
			t.Setenv("TEST_MARKER", marker)
			_, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := ssh.NewSignerFromKey(private)
			if err != nil {
				t.Fatal(err)
			}
			cert := &ssh.Certificate{Key: signer.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"user"}, ValidBefore: ssh.CertTimeInfinity}
			if err := cert.SignCert(rand.Reader, signer); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile("cert.pub", ssh.MarshalAuthorizedKey(cert), 0600); err != nil {
				t.Fatal(err)
			}
			old := os.Args
			os.Args = []string{"cerberus-session", "--cert", "cert.pub", "--key", "key", "--script", script, "--", "host"}
			t.Cleanup(func() { os.Args = old })

			err = run()
			if err == nil || !strings.Contains(err.Error(), "--script must be an absolute path") {
				t.Fatalf("run() = %v, want a refusal of the script path", err)
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatalf("ssh or the script ran: %v", err)
			}
		})
	}
}
