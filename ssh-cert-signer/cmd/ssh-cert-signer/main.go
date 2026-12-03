// Command ssh-cert-signer runs inside an AWS Nitro Enclave. It loads the
// KMS-encrypted CA key on startup (using NSM attestation when /dev/nsm is
// available) and then accepts SSH-certificate signing requests over VSOCK
// from the parent instance's ssh-cert-api.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"net"
	"os/signal"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/mdlayher/vsock"
	"golang.org/x/crypto/ssh"

	"github.com/pkilar/cerberus/constants"
	"github.com/pkilar/cerberus/logging"
	"github.com/pkilar/cerberus/messages"
	"github.com/pkilar/cerberus/ssh-cert-signer/internal/attestation"
	"github.com/pkilar/cerberus/ssh-cert-signer/internal/handlers"
	"github.com/pkilar/cerberus/version"
)

const (
	// maxConcurrentConnections caps in-flight signing requests so a
	// misbehaving host cannot exhaust enclave memory by opening many
	// simultaneous VSOCK connections.
	maxConcurrentConnections = 32
	// connDeadline bounds each request's read and write window. The host
	// client (see ssh-cert-api/internal/enclave/client.go) sets a 30s
	// connection deadline; this is the per-message slice within that.
	connDeadline = 5 * time.Second
	// maxRequestBytes is the largest single request the scanner accepts.
	// The host caps inbound /sign bodies at 64 KiB; the enclave envelope
	// adds principals/permissions/audit attributes on top, so 256 KiB
	// gives generous headroom while still bounding memory per connection.
	maxRequestBytes = 256 * 1024
	// acceptBackoffInitial/Max bound the retry delay after a transient
	// listener.Accept() error. accept(2) on the non-blocking vsock socket
	// returns instantly, so an unconditional retry would spin at 100% CPU and
	// flood the log under a persistent fault (e.g. fd exhaustion); a capped
	// backoff lets the listener recover instead.
	acceptBackoffInitial = 5 * time.Millisecond
	acceptBackoffMax     = 1 * time.Second
)

var (
	// caSigner is written by the key-load handlers and read by every
	// concurrent handleSignSshKey. atomic.Pointer prevents a data race
	// between a (re-)load and an in-flight sign on the hot path.
	caSigner atomic.Pointer[ssh.Signer]
	// gate enforces the one-shot CA-key load handshake (see keyLoadGate).
	gate keyLoadGate
	// attestProvider is initialized in main before any goroutines spawn,
	// so the goroutine-spawn happens-before edge makes plain access safe.
	attestProvider *attestation.Provider

	// errUnexpectedCommand is returned when a Request arrives with no
	// recognized variant set. Named so log parsing can match it.
	errUnexpectedCommand = errors.New("unexpected command")

	// Gate refusals — package-level sentinels so callers and tests match with
	// errors.Is instead of substring-matching the message. The wording is also
	// the string the host sees over VSOCK, so keep it descriptive.
	errCompleteWithoutBegin   = errors.New("CompleteKeyLoad without a preceding BeginKeyLoad; refusing")
	errCompleteDifferentKey   = errors.New("CompleteKeyLoad would replace the loaded CA signer with a different key; refusing")
	errLoadDirectDifferentKey = errors.New("BeginKeyLoad decrypted a different CA key than the one already loaded; refusing")
)

// keyLoadGate enforces the integrity of the CA-key load handshake: the installed
// CA identity is pinned on first load and never changes for the life of the
// enclave process. A BeginKeyLoad arms an attested load, the matching
// CompleteKeyLoad installs the signer, and any later load that would install a
// DIFFERENT key is refused.
//
// Crucially, a re-load of the SAME key is accepted idempotently. The enclave
// (cerberus-signer) and the host (cerberus-api) are separate, decoupled systemd
// units, and the host re-drives BeginKeyLoad→CompleteKeyLoad on every host-side
// restart (a routine op for TLS/keytab/config/LDAP changes — see docs/RUNBOOK.md)
// while the enclave keeps running with the key already installed. Refusing those
// re-drives would wedge the API in a restart loop; allowing them to swap the key
// would reopen the attack. Pinning the identity does both: idempotent re-load
// for the legitimate same-key restart, hard refusal for a host-driven swap.
//
// This closes two attacks the host-mediated protocol would otherwise hand a
// compromised host: a CompleteKeyLoad with no preceding BeginKeyLoad, and a
// CompleteKeyLoad that swaps the live CA for a host-selected key after one is
// installed. (KMS recipient attestation authenticates the enclave recipient, not
// which ciphertext the host chose to decrypt; the optional CA_PUBLIC_KEY_PATH pin
// — see handlers.parseCASigner — is the control for FIRST-load ciphertext
// substitution, a separate concern from this gate.)
//
// The gate's mutex is taken only on the load handshake; the sign hot path never
// touches it — it reads caSigner (an atomic.Pointer) locklessly.
type keyLoadGate struct {
	mu    sync.Mutex
	armed bool // a BeginKeyLoad armed an attested load awaiting CompleteKeyLoad
}

// arm records that an attested BeginKeyLoad was issued and a CompleteKeyLoad is
// expected. Always serviceable: the host must be able to (re-)drive the
// handshake at any time; CompleteKeyLoad is where a key swap is actually blocked.
func (g *keyLoadGate) arm() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.armed = true
}

// loadDirect installs a signer the enclave decrypted itself (development path,
// no host round-trip). Idempotent if the same key is already installed; refused
// if a different key is installed.
func (g *keyLoadGate) loadDirect(signer ssh.Signer) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.armed = false // dev path never arms; reset defensively to keep state unambiguous
	if cur := caSigner.Load(); cur != nil {
		if !samePublicKey(*cur, signer) {
			return errLoadDirectDifferentKey
		}
		return nil // same key already installed — idempotent
	}
	caSigner.Store(&signer)
	return nil
}

// completeLoad installs the CA signer produced by install, but only if a
// BeginKeyLoad armed the load. install (the CMS decrypt + signer parse) runs
// under the gate so concurrent CompleteKeyLoads serialize. Every CompleteKeyLoad
// that gets past the arm check DISARMS the gate, success or failure: a failed
// Complete needs a fresh BeginKeyLoad before the next attempt. This is one half of
// the CBC padding-oracle defence (the other is the single-use attestation RSA key):
// a host must not be able to replay forged envelopes against one armed load. The
// real host never retries Complete without a new Begin (a startup failure is fatal
// and systemd restarts the whole handshake), so nothing legitimate is lost.
// If a signer is already installed, a re-load of the SAME key is accepted
// idempotently (legitimate host restart) and a DIFFERENT key is refused
// (host-driven swap) — the live CA never changes after first load.
func (g *keyLoadGate) completeLoad(install func() (ssh.Signer, error)) (ssh.Signer, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.armed {
		return nil, errCompleteWithoutBegin
	}
	g.armed = false // disarm before install: every outcome, including a failure, needs a new Begin
	signer, err := install()
	if err != nil {
		return nil, err
	}
	if cur := caSigner.Load(); cur != nil {
		if !samePublicKey(*cur, signer) {
			return nil, errCompleteDifferentKey
		}
		return *cur, nil // same key already installed — idempotent, no swap
	}
	caSigner.Store(&signer)
	return signer, nil
}

// samePublicKey reports whether two signers carry the same public key — the
// stable identity check behind the gate's "the CA never changes after first
// load" invariant.
func samePublicKey(a, b ssh.Signer) bool {
	return bytes.Equal(a.PublicKey().Marshal(), b.PublicKey().Marshal())
}

func main() {
	showVersion := flag.Bool("V", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.Version)
		return
	}

	log.Println("Starting Enclave Signing Service...")

	// Initialize attestation provider (gracefully degrades outside enclaves)
	attestProvider = attestation.NewProvider()
	defer attestProvider.Close()
	if attestProvider.IsAvailable() {
		log.Println("NSM device detected — attestation enabled")
	} else {
		log.Println("NSM device not found — running without attestation (development mode)")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	listener, err := vsock.Listen(constants.EnclaveListeningPort, nil)
	if err != nil {
		log.Fatalf("FATAL: failed to listen on vsock port %d: %v", constants.EnclaveListeningPort, err)
	}
	// Close the listener exactly once across the two paths that need to do
	// it: AfterFunc closes early on ctx cancellation (to unblock Accept), and
	// the deferred wrapper closes on normal return.
	var listenerCloseOnce sync.Once
	closeListener := func() { listenerCloseOnce.Do(func() { _ = listener.Close() }) }
	defer closeListener()
	context.AfterFunc(ctx, closeListener)
	log.Printf("Listening on vsock port %d...", constants.EnclaveListeningPort)

	var wg sync.WaitGroup
	sem := make(chan struct{}, maxConcurrentConnections)

	var acceptBackoff time.Duration
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				log.Println("Shutdown signal received — stopping accept loop")
				break
			}
			// Transient Accept error (e.g. EMFILE/ENFILE under fd exhaustion):
			// back off with a capped delay instead of hot-spinning, and stop
			// promptly if shutdown fires during the wait.
			acceptBackoff = min(max(acceptBackoff*2, acceptBackoffInitial), acceptBackoffMax)
			log.Printf("ERROR: failed to accept connection (retrying in %s): %v", acceptBackoff, err)
			t := time.NewTimer(acceptBackoff)
			select {
			case <-ctx.Done():
				t.Stop()
				log.Println("Shutdown during accept backoff — stopping accept loop")
			case <-t.C:
				continue
			}
			break
		}
		acceptBackoff = 0 // reset after a successful accept

		// Bounded concurrency: block here if at the per-process limit.
		// During shutdown, drop the just-accepted conn instead of queueing.
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			_ = conn.Close()
			continue
		}

		wg.Go(func() {
			defer func() { <-sem }()
			handleConnection(ctx, conn)
		})
	}

	log.Println("Draining in-flight connections...")
	wg.Wait()
	log.Println("Enclave signing service stopped cleanly")
}

// handleConnection reads requests from conn, signing each one and writing the
// response, until the peer closes, the deadline expires, or ctx is cancelled.
func handleConnection(ctx context.Context, conn net.Conn) {
	defer func() { _ = conn.Close() }()
	// Tear the connection down immediately on shutdown rather than waiting
	// up to connDeadline for the in-flight Scan to time out.
	stopOnCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopOnCancel()
	logging.DebugContext(ctx, "Accepted new connection from parent instance.")

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 64*1024), maxRequestBytes)

	for {
		// Reset the read deadline at the top of every iteration so a
		// connection that serves multiple requests doesn't burn its
		// budget on processing time of the previous one.
		if err := conn.SetReadDeadline(time.Now().Add(connDeadline)); err != nil {
			log.Printf("ERROR: failed to set read deadline: %v", err)
			return
		}

		if !scanner.Scan() {
			err := scanner.Err()
			if err != nil && !errors.Is(err, net.ErrClosed) {
				log.Printf("ERROR: scanner.Scan() failed: %s", err)
			}
			// Turn an oversize request into a structured reply so the host
			// sees "request too large" instead of a bare connection drop.
			if errors.Is(err, bufio.ErrTooLong) {
				resp := createErrorResponse(fmt.Errorf("request exceeds %d bytes", maxRequestBytes))
				_ = sendResponse(conn, resp)
			}
			return
		}

		response := processRequest(ctx, scanner.Bytes())
		if err := sendResponse(conn, response); err != nil {
			log.Printf("ERROR: failed to send response: %v", err)
			return
		}

		if ctx.Err() != nil {
			return
		}
	}
}

// processRequest handles a single request and returns the response. It
// recovers from panics so a single buggy handler doesn't drop the connection
// without a structured log, and redacts the parsed request before debug
// logging so any future secret material never reaches stderr.
func processRequest(ctx context.Context, requestBytes []byte) (resp messages.Response) {
	defer func() {
		if p := recover(); p != nil {
			slog.Error("signer.panic", "panic", p, "stack", string(debug.Stack()))
			resp = createErrorResponse(fmt.Errorf("internal error"))
		}
	}()

	var req messages.Request
	if err := json.Unmarshal(requestBytes, &req); err != nil {
		// Don't log requestBytes — they may carry unredactable secret material
		// for a payload that just happens to fail JSON parsing.
		logging.DebugContext(ctx, "recv: <unparseable JSON: %v>", err)
		return createErrorResponse(fmt.Errorf("json.Unmarshal failed: %w", err))
	}
	logging.DebugContext(ctx, "recv: %s", messages.RedactedJSON(req))

	// The wire-protocol contract in messages.Request says exactly one variant
	// is non-nil. Refuse ambiguous payloads rather than silently picking the
	// first one — a misbehaving host that sets two variants must not be able
	// to smuggle one operation past host-side checks while another executes.
	nVariants := 0
	if req.BeginKeyLoad != nil {
		nVariants++
	}
	if req.CompleteKeyLoad != nil {
		nVariants++
	}
	if req.SignSshKey != nil {
		nVariants++
	}
	if req.Ping != nil {
		nVariants++
	}
	if req.GetEnclaveMetrics != nil {
		nVariants++
	}
	if nVariants > 1 {
		return createErrorResponse(errors.New("multiple request variants set; expected exactly one"))
	}

	switch {
	case req.BeginKeyLoad != nil:
		return handleBeginKeyLoad(ctx)
	case req.CompleteKeyLoad != nil:
		return handleCompleteKeyLoad(ctx, *req.CompleteKeyLoad)
	case req.SignSshKey != nil:
		return handleSignSshKey(ctx, *req.SignSshKey)
	case req.Ping != nil:
		return handlePing()
	case req.GetEnclaveMetrics != nil:
		return handleGetEnclaveMetrics()
	default:
		return createErrorResponse(errUnexpectedCommand)
	}
}

// handlePing returns a Pong reporting whether the CA signer has been loaded.
// Used by the host's /health endpoint to surface enclave health to a load
// balancer; intentionally does no KMS or crypto work.
func handlePing() messages.Response {
	loaded := caSigner.Load() != nil
	return messages.Response{
		Pong: &messages.PingResponse{SignerLoaded: loaded},
	}
}

// handleGetEnclaveMetrics samples /proc/stat and /proc/meminfo inside the
// enclave and returns the snapshot. The host polls this on a slow cadence
// and exposes the values through its /metrics endpoint.
func handleGetEnclaveMetrics() messages.Response {
	resp, err := handlers.ReadEnclaveMetrics()
	if err != nil {
		return createErrorResponse(err)
	}
	return messages.Response{
		EnclaveMetrics: &resp,
	}
}

func handleBeginKeyLoad(ctx context.Context) messages.Response {
	// A BeginKeyLoad is always serviceable. The host re-drives the handshake on
	// every host-side restart (the enclave outlives the host process), so this
	// must keep working after the key is loaded; the gate enforces that a re-load
	// installs the same key, never a swap.
	res, err := handlers.BeginKeyLoad(ctx, attestProvider)
	if err != nil {
		return createErrorResponse(err)
	}
	if res.Signer != nil {
		// Development path: the enclave decrypted the key itself.
		if err := gate.loadDirect(res.Signer); err != nil {
			slog.WarnContext(ctx, "loadkey.begin.refused", "error", err)
			return createErrorResponse(err)
		}
		return messages.Response{BeginKeyLoad: &messages.BeginKeyLoadResponse{Loaded: true}}
	}
	// Attested path: arm the load before handing the host the attestation
	// document + ciphertext it needs to drive the KMS Decrypt.
	gate.arm()
	return messages.Response{BeginKeyLoad: &messages.BeginKeyLoadResponse{
		AttestationDocument: res.AttestationDocument,
		CiphertextBlob:      res.CiphertextBlob,
	}}
}

func handleCompleteKeyLoad(ctx context.Context, req messages.CompleteKeyLoadRequest) messages.Response {
	// The gate refuses a CompleteKeyLoad with no preceding BeginKeyLoad, and a
	// repeated CompleteKeyLoad once a signer is installed, before the CMS
	// envelope is decrypted.
	if _, err := gate.completeLoad(func() (ssh.Signer, error) {
		return handlers.CompleteKeyLoad(ctx, attestProvider, req.CiphertextForRecipient)
	}); err != nil {
		slog.WarnContext(ctx, "loadkey.complete.refused", "error", err)
		return createErrorResponse(err)
	}
	return messages.Response{CompleteKeyLoad: &messages.CompleteKeyLoadResponse{Success: true}}
}

func handleSignSshKey(ctx context.Context, req messages.EnclaveSigningRequest) messages.Response {
	signer := caSigner.Load()
	if signer == nil {
		return createErrorResponse(errors.New("CA signer is not initialized; the CA key has not been loaded yet"))
	}

	signResponse, err := handlers.SignPublicKey(ctx, *signer, req)
	if err != nil {
		return createErrorResponse(err)
	}

	logging.DebugContext(ctx, "res: %v", signResponse.SignedKey)
	return messages.Response{
		SignSshKey: signResponse,
	}
}

func createErrorResponse(err error) messages.Response {
	log.Printf("request failed: %s", err)
	errMsg := err.Error()
	return messages.Response{
		Error: &errMsg,
	}
}

func sendResponse(conn net.Conn, response messages.Response) error {
	responseBytes, err := json.Marshal(response)
	if err != nil {
		return fmt.Errorf("failed to marshal response: %w", err)
	}

	if err := conn.SetWriteDeadline(time.Now().Add(connDeadline)); err != nil {
		return fmt.Errorf("failed to set write deadline: %w", err)
	}

	// Single Write so the JSON object and its newline framing land in the
	// same syscall — mirrors the host client's append-then-write pattern in
	// ssh-cert-api/internal/enclave/client.go.
	if _, err := conn.Write(append(responseBytes, '\n')); err != nil {
		return fmt.Errorf("failed to write response: %w", err)
	}

	return nil
}
