// cerberus-session keeps certificate renewal credentials on the SSH client.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const challengePrefix = "cerberus-session-renewal-v1\x00"
const maxMessage = 64 << 10

type request struct {
	Challenge []byte `json:"challenge"`
	Serial    uint64 `json:"serial"`
}
type response struct {
	Certificate string         `json:"certificate,omitempty"`
	Signature   *ssh.Signature `json:"signature,omitempty"`
	Error       string         `json:"error,omitempty"`
}
type bridge struct {
	seen                                               map[string]struct{}
	recent                                             []string
	agentConnection                                    io.Closer
	original                                           *ssh.Certificate
	signer                                             ssh.Signer
	script, pubkey, url, cacert, auth, principals, dir string
	mu                                                 sync.Mutex
}

func certificate(path string) (*ssh.Certificate, error) {
	// #nosec G304 -- Path is a local CLI certificate or this process's renewal output, never a remote request field.
	b, e := os.ReadFile(path)
	if e != nil {
		return nil, e
	}
	k, _, _, _, e := ssh.ParseAuthorizedKey(b)
	if e != nil {
		return nil, e
	}
	c, ok := k.(*ssh.Certificate)
	if !ok {
		return nil, errors.New("identity is not a certificate")
	}
	return c, nil
}
func renewable(c *ssh.Certificate) bool {
	a, ok := c.Extensions["permit-session-renewal@cerberus"]
	b, ok2 := c.Extensions["terminate-on-cert-expiry@cerberus"]
	return ok && ok2 && a == "" && b == "" && c.CertType == ssh.UserCert && c.ValidBefore != ssh.CertTimeInfinity
}

// changedField names the first way renewed differs from original in identity or
// policy, or returns "" if it does not. A legitimate renewal re-signs the same
// policy, so key id, subject key, CA key, principals, critical options and
// extensions must all match; only serial, nonce and validity may move. Principals
// compare as sets: the API may order them differently between issuances.
func changedField(original, renewed *ssh.Certificate) string {
	switch {
	case renewed.KeyId != original.KeyId:
		return "key_id"
	case !bytes.Equal(renewed.Key.Marshal(), original.Key.Marshal()):
		return "public_key"
	case !bytes.Equal(renewed.SignatureKey.Marshal(), original.SignatureKey.Marshal()):
		return "ca_key"
	case !renewable(renewed):
		return "renewable"
	case !slices.Equal(slices.Sorted(slices.Values(renewed.ValidPrincipals)), slices.Sorted(slices.Values(original.ValidPrincipals))):
		return "principals"
	case !maps.Equal(renewed.CriticalOptions, original.CriticalOptions):
		return "critical_options"
	case !maps.Equal(renewed.Extensions, original.Extensions):
		return "extensions"
	}
	return ""
}
func matchingSigner(key string, public ssh.PublicKey) (ssh.Signer, io.Closer, error) {
	// #nosec G304 -- The workstation user selects their private key via --key; remote requests cannot select files.
	b, e := os.ReadFile(key)
	if e == nil {
		s, err := ssh.ParsePrivateKey(b)
		if err == nil && bytes.Equal(s.PublicKey().Marshal(), public.Marshal()) {
			return s, nil, nil
		}
	}
	// #nosec G704 -- SSH_AUTH_SOCK selects the workstation user's local Unix agent; remote requests cannot set it.
	c, e := net.DialTimeout("unix", os.Getenv("SSH_AUTH_SOCK"), 3*time.Second)
	if e != nil {
		return nil, nil, errors.New("original key unavailable; unlock it in ssh-agent")
	}
	_ = c.SetDeadline(time.Now().Add(90 * time.Second))
	ss, e := agent.NewClient(c).Signers()
	if e == nil {
		for _, s := range ss {
			p := s.PublicKey()
			if cert, ok := p.(*ssh.Certificate); ok {
				p = cert.Key
			}
			if bytes.Equal(p.Marshal(), public.Marshal()) {
				return s, c, nil
			}
		}
	}
	c.Close()
	return nil, nil, errors.New("original key not present in ssh-agent")
}

// proofSignature signs the renewal challenge with the original key. For an RSA
// key (also when the signer is backed by a certificate for it) Sign would
// produce an ssh-rsa signature, which is SHA-1, so it is asked for rsa-sha2-512
// instead; a signer that cannot be asked, or that answers with something else,
// is refused rather than falling back. Other key types have a single algorithm.
func proofSignature(signer ssh.Signer, data []byte) (*ssh.Signature, error) {
	pub := signer.PublicKey()
	if cert, ok := pub.(*ssh.Certificate); ok {
		pub = cert.Key
	}
	if pub.Type() != ssh.KeyAlgoRSA {
		return signer.Sign(rand.Reader, data)
	}
	algorithmSigner, ok := signer.(ssh.AlgorithmSigner)
	if !ok {
		return nil, errors.New("RSA signer cannot select a signature algorithm")
	}
	if multi, ok := signer.(ssh.MultiAlgorithmSigner); ok && !slices.Contains(multi.Algorithms(), ssh.KeyAlgoRSASHA512) {
		return nil, fmt.Errorf("RSA signer does not offer %s", ssh.KeyAlgoRSASHA512)
	}
	sig, err := algorithmSigner.SignWithAlgorithm(rand.Reader, data, ssh.KeyAlgoRSASHA512)
	if err != nil {
		return nil, err
	}
	if sig.Format != ssh.KeyAlgoRSASHA512 {
		return nil, fmt.Errorf("RSA signer produced a %s signature, want %s", sig.Format, ssh.KeyAlgoRSASHA512)
	}
	return sig, nil
}

// verifyRenewed checks that c is signed by its own signature key and is valid at
// this moment. changedField has already tied that key to the original's CA, so
// this is what makes the CA's signature, not just the matching fields, count.
func verifyRenewed(c *ssh.Certificate) error {
	if len(c.ValidPrincipals) == 0 {
		return errors.New("certificate has no principals")
	}
	checker := &ssh.CertChecker{SupportedCriticalOptions: slices.Collect(maps.Keys(c.CriticalOptions))}
	return checker.CheckCert(c.ValidPrincipals[0], c)
}

func (b *bridge) renew(ctx context.Context, r request) response {
	if r.Serial != b.original.Serial || len(r.Challenge) != len(challengePrefix)+32 || !bytes.HasPrefix(r.Challenge, []byte(challengePrefix)) {
		return response{Error: "invalid renewal challenge"}
	}
	if !b.mu.TryLock() {
		return response{Error: "renewal already in progress"}
	}
	defer b.mu.Unlock()
	if b.seen == nil {
		b.seen = make(map[string]struct{})
	}
	challengeID := string(r.Challenge)
	if _, used := b.seen[challengeID]; used {
		return response{Error: "challenge already used"}
	}
	if len(b.recent) >= 128 {
		delete(b.seen, b.recent[0])
		b.recent = b.recent[1:]
	}
	b.recent = append(b.recent, challengeID)
	b.seen[challengeID] = struct{}{}
	// Each renewal has its own output; concurrent normal cssh calls cannot replace it.
	out := filepath.Join(b.dir, "renewed-cert.pub")
	args := []string{"--force", "--sign-only", "--pubkey", b.pubkey, "--url", b.url, "--principals", b.principals}
	if b.cacert != "" {
		args = append(args, "--cacert", b.cacert)
	}
	// #nosec G204 -- The local user chooses --script; shell source is fixed and paths/arguments are quoted, not interpolated.
	cmd := exec.CommandContext(ctx, "sh", append([]string{"-c", `. "$CSSH_SCRIPT_PATH"; cssh "$@"`, "cssh"}, args...)...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = append(os.Environ(), "CSSH_SCRIPT_PATH="+b.script, "CSSH_AUTH="+b.auth, "CSSH_CERT_OUTPUT="+out)
	cmd.Stderr = os.Stderr
	if e := cmd.Run(); e != nil {
		return response{Error: "local certificate authentication failed"}
	}
	c, e := certificate(out)
	if e != nil {
		return response{Error: "invalid renewed certificate"}
	}
	if field := changedField(b.original, c); field != "" {
		// The peer gets one generic error; the local user needs the reason.
		slog.Warn("session.renew.policy_changed", "field", field, "key_id", b.original.KeyId, "serial", b.original.Serial)
		return response{Error: "renewed certificate changed identity or policy"}
	}
	if err := verifyRenewed(c); err != nil {
		slog.Warn("session.renew.invalid_cert", "reason", err.Error(), "key_id", b.original.KeyId, "serial", b.original.Serial)
		return response{Error: "renewed certificate changed identity or policy"}
	}
	if c, ok := b.agentConnection.(net.Conn); ok {
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	}
	sig, e := proofSignature(b.signer, r.Challenge)
	if e != nil {
		slog.Warn("session.renew.proof_failed", "reason", e.Error(), "key_id", b.original.KeyId, "serial", b.original.Serial)
		return response{Error: "original key could not sign renewal proof"}
	}
	return response{Certificate: string(ssh.MarshalAuthorizedKey(c)), Signature: sig}
}
func (b *bridge) handle(ctx context.Context, c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Minute))
	line, e := bufio.NewReader(io.LimitReader(c, maxMessage+1)).ReadBytes('\n')
	if e != nil || len(line) > maxMessage {
		return
	}
	var r request
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil {
		return
	}
	requestCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	_ = json.NewEncoder(c).Encode(b.renew(requestCtx, r))
}
func run() error {
	f := flag.NewFlagSet("cerberus-session", flag.ContinueOnError)
	cert := f.String("cert", "", "original certificate")
	key := f.String("key", "", "original private key")
	script := f.String("script", "/etc/profile.d/cssh.sh", "cssh script")
	pub := f.String("pubkey", "", "public key")
	url := f.String("url", "", "API URL")
	ca := f.String("cacert", "", "CA bundle")
	auth := f.String("auth", "kerberos", "authentication mode")
	principals := f.String("principals", "", "original requested principals")
	if e := f.Parse(os.Args[1:]); e != nil {
		return e
	}
	if len(f.Args()) == 0 {
		return errors.New("missing SSH arguments")
	}
	// A renewal sources the script from the session's directory, when the remote
	// side asks for one: a relative path would name whatever file is there.
	if !filepath.IsAbs(*script) {
		return fmt.Errorf("--script must be an absolute path, got %q", *script)
	}
	original, e := certificate(*cert)
	if e != nil {
		return e
	}
	sshArgs := []string{"-o", "IdentitiesOnly=yes", "-o", "PreferredAuthentications=publickey", "-i", *key, "-o", "CertificateFile=" + *cert}
	if !renewable(original) {
		// #nosec G204 -- This workstation CLI intentionally forwards its user's SSH arguments to fixed ssh, without a shell.
		cmd := exec.Command("ssh", append(sshArgs, f.Args()...)...)
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		return cmd.Run()
	}
	if value, ok := original.Extensions["permit-port-forwarding"]; !ok || value != "" {
		return errors.New("renewable certificate must permit port forwarding")
	}
	signer, closer, e := matchingSigner(*key, original.Key)
	if e != nil {
		return e
	}
	if closer != nil {
		defer closer.Close()
	}
	dir, e := os.MkdirTemp("", "cerberus-renew-")
	if e != nil {
		return e
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			fmt.Fprintln(os.Stderr, "cerberus-session: cleanup:", err)
		}
	}()
	// Pin the actual login certificate as well as the renewal identity.
	pinned := filepath.Join(dir, "login-cert.pub")
	if e = os.WriteFile(pinned, ssh.MarshalAuthorizedKey(original), 0600); e != nil {
		return e
	}
	sshArgs[len(sshArgs)-1] = "CertificateFile=" + pinned
	socket := filepath.Join(dir, "bridge.sock")
	listener, e := net.Listen("unix", socket)
	if e != nil {
		return e
	}
	defer listener.Close()
	if e = os.Chmod(socket, 0600); e != nil {
		return e
	}
	nonce := make([]byte, 16)
	if _, e = rand.Read(nonce); e != nil {
		return e
	}
	remote := "/tmp/cerberus-renew-" + hex.EncodeToString(nonce) + ".sock"
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	b := &bridge{original: original, signer: signer, agentConnection: closer, script: *script, pubkey: *pub, url: *url, cacert: *ca, auth: *auth, principals: *principals, dir: dir}
	var handlers sync.WaitGroup
	slots := make(chan struct{}, 1)
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			select {
			case slots <- struct{}{}:
				handlers.Add(1)
				go func() {
					defer handlers.Done()
					defer func() { <-slots }()
					done := make(chan struct{})
					go func() {
						select {
						case <-ctx.Done():
							c.Close()
						case <-done:
						}
					}()
					b.handle(ctx, c)
					close(done)
				}()
			default:
				c.Close()
			}
		}
	}()

	sshArgs = append(sshArgs, "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ExitOnForwardFailure=yes", "-o", "StreamLocalBindMask=0177", "-o", "SetEnv=CERBERUS_RENEW_SOCKET="+remote, "-R", remote+":"+socket)
	// #nosec G204 -- This workstation CLI intentionally forwards its user's SSH arguments to fixed ssh, without a shell.
	cmd := exec.CommandContext(ctx, "ssh", append(sshArgs, f.Args()...)...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	err := cmd.Run()
	cancel()
	listener.Close()
	<-acceptDone
	handlers.Wait()
	return err
}
func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "cerberus-session:", e)
		var x *exec.ExitError
		if errors.As(e, &x) {
			os.Exit(x.ExitCode())
		}
		os.Exit(1)
	}
}
