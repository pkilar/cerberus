// Command ssh-cert-api is the host-side HTTPS gateway. It authenticates users
// via Kerberos SPNEGO, enforces per-group authorization via Casbin, rate-limits
// per principal, and forwards approved signing requests over VSOCK to the
// ssh-cert-signer running in a Nitro Enclave.
package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/pkilar/cerberus/constants"
	"github.com/pkilar/cerberus/logging"
	"github.com/pkilar/cerberus/ssh-cert-api/internal/api"
	"github.com/pkilar/cerberus/ssh-cert-api/internal/auth"
	"github.com/pkilar/cerberus/ssh-cert-api/internal/authz"
	"github.com/pkilar/cerberus/ssh-cert-api/internal/config"
	"github.com/pkilar/cerberus/ssh-cert-api/internal/enclave"
	"github.com/pkilar/cerberus/ssh-cert-api/internal/keyload"
	cerberusldap "github.com/pkilar/cerberus/ssh-cert-api/internal/ldap"
	"github.com/pkilar/cerberus/version"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/errgroup"
)

const shutdownGrace = 10 * time.Second

// maxCanaryBytes caps the KMS policy canary file. A KMS ciphertext is at most
// ~6 KiB; 64 KiB is generous without letting a wrong path (a log, a device)
// be slurped into memory.
const maxCanaryBytes = 64 << 10

// loadCanary reads the KMS policy canary ciphertext named by
// KMS_POLICY_CANARY_PATH. set is whether the variable was present at all
// (os.LookupEnv), so a blank value is an operator error rather than "off".
// Returns nil, nil when the check is not requested.
func loadCanary(path string, set bool) ([]byte, error) {
	if !set {
		return nil, nil
	}
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("KMS_POLICY_CANARY_PATH is set but empty")
	}
	// #nosec G304 -- path comes from the KMS_POLICY_CANARY_PATH env var set by the
	// operator, like CONFIG_PATH; the read is size-capped below.
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read canary: %w", err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxCanaryBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read canary %s: %w", path, err)
	}
	switch {
	case len(data) == 0:
		return nil, fmt.Errorf("canary file %s is empty", path)
	case len(data) > maxCanaryBytes:
		return nil, fmt.Errorf("canary file %s is larger than %d bytes; a KMS ciphertext is at most ~6 KiB", path, maxCanaryBytes)
	}
	return data, nil
}

// kmsPolicyReminder is the detail text of the startup.kms_policy_reminder event.
func kmsPolicyReminder(canaryConfigured bool) string {
	const base = "KMS key policy must deny non-attested Decrypt (kms:RecipientAttestation:PCR0 condition, no unconditioned Decrypt); see docs/kms-attestation-policy.md"
	if canaryConfigured {
		return base + "; KMS_POLICY_CANARY_PATH is set, so startup will verify that a plain Decrypt is denied"
	}
	return base + "; KMS_POLICY_CANARY_PATH is unset, so the startup check that a plain Decrypt is denied is OFF " +
		"(set it to a canary ciphertext under the same CMK to enable)"
}

func main() {
	showVersion := flag.Bool("V", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.Version)
		return
	}

	log.Println("Starting SSH Certificate API...")

	// --- 1. Load Configuration ---
	configPath := cmp.Or(os.Getenv("CONFIG_PATH"), "configs/config.yaml")
	logging.Debug("Using config path: %s", configPath)
	cfg, err := config.LoadConfig(configPath)
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}
	slog.Info("startup.policy_fingerprint", "fingerprint", cfg.PolicyFingerprint())
	logging.Debug("Configuration loaded successfully.")

	// Non-fatal config-hygiene warnings: bare static_attributes keys and any
	// LDAP-block diagnostics that don't justify refusing to start (e.g.,
	// long cache TTL, plaintext URL). Logged once at startup; the service
	// continues. The Kind field is the slog event name.
	for _, w := range cfg.Warnings() {
		attrs := []any{"detail", w.Detail}
		if w.Backend != "" {
			attrs = append(attrs, "backend", w.Backend)
		}
		if w.Group != "" {
			attrs = append(attrs, "group", w.Group)
		}
		if w.Key != "" {
			attrs = append(attrs, "key", w.Key)
		}
		slog.Warn(w.Kind, attrs...)
	}

	// --- 2. Initialize Dependencies ---
	kerberosAuthenticator, err := auth.NewKerberosAuthenticator(cfg.KeytabPath, cfg.ServicePrincipal)
	if err != nil {
		log.Fatalf("Failed to initialize Kerberos authenticator: %v", err)
	}

	// Authentication method(s). Kerberos/SPNEGO is always present. When OIDC is
	// enabled, both are wrapped behind a scheme-dispatching MultiAuthenticator;
	// when disabled, the bare Kerberos authenticator is used and behavior is
	// byte-for-byte unchanged. OIDC discovery runs here and fails startup fast
	// (like the LDAP initial-bind probe) if the issuer is unreachable — the host
	// has network, unlike the enclave.
	authenticator := auth.Authenticator(kerberosAuthenticator)
	if cfg.OAuth.Enabled {
		discoveryCtx, discoveryCancel := context.WithTimeout(context.Background(), cfg.OAuth.HTTPTimeout)
		oidcAuthenticator, err := auth.NewOIDCAuthenticator(discoveryCtx, cfg.OAuth)
		discoveryCancel()
		if err != nil {
			log.Fatalf("Failed to initialize OIDC authenticator: %v", err)
		}
		authenticator = auth.NewMultiAuthenticator(kerberosAuthenticator, oidcAuthenticator)
		slog.Info("oauth.startup.ready", "issuer", cfg.OAuth.Issuer, "audiences", cfg.OAuth.Audiences)
	}

	enclaveClient := enclave.New()
	defer func() { _ = enclaveClient.Close() }()

	// --- 3. Load the CA key into the enclave (host-mediated attested decrypt) ---
	// The enclave has no network. Rather than proxy its KMS traffic, the host
	// performs the KMS Decrypt itself using its own instance-role credentials and
	// the enclave's attestation document; KMS returns the plaintext encrypted to
	// the enclave's attestation public key, so the host never sees the plaintext
	// CA key. Bounded so a hung KMS call cannot wedge startup; 60s comfortably
	// covers attestation + KMS round trip + key parse.
	//
	// Operator reminder: the host holds both the ciphertext and kms:Decrypt, so the
	// CMK policy MUST grant Decrypt only under a kms:RecipientAttestation (PCR0)
	// condition and MUST NOT grant an unconditioned Decrypt. See docs/kms-attestation-policy.md.
	//
	// Opt-in verification: KMS_POLICY_CANARY_PATH names a throwaway ciphertext under the
	// same CMK. It is read here, before the KMS client exists, so a bad path stops
	// startup early; keyload.Run then proves a plain Decrypt of it is denied.
	canaryPath, canarySet := os.LookupEnv("KMS_POLICY_CANARY_PATH")
	canary, err := loadCanary(canaryPath, canarySet)
	if err != nil {
		log.Fatalf("Failed to load KMS policy canary: %v", err)
	}
	slog.Info("startup.kms_policy_reminder", "detail", kmsPolicyReminder(canary != nil))
	var loadOpts []keyload.Option
	if canary != nil {
		loadOpts = append(loadOpts, keyload.WithPolicyCanary(canary))
	}
	region := cmp.Or(os.Getenv("AWS_REGION"), "us-east-1")
	logging.Debug("Loading CA key into enclave (host-mediated attested KMS decrypt)...")
	loadCtx, loadCancel := context.WithTimeout(context.Background(), 60*time.Second)
	kmsDecrypter, err := keyload.NewAWSDecrypter(loadCtx, region)
	if err != nil {
		loadCancel()
		log.Fatalf("Failed to initialize KMS client: %v", err)
	}
	if err := keyload.Run(loadCtx, enclaveClient, kmsDecrypter, loadOpts...); err != nil {
		loadCancel()
		log.Fatalf("Failed to load CA key into enclave: %v", err)
	}
	loadCancel()
	logging.Debug("Enclave CA key loaded successfully")

	// The enclave signs whatever reaches its VSOCK port and cannot re-authorize
	// (docs/THREAT-MODEL.md SIGN-1); only cerberus-vsock-watch's enforcing LSM
	// gate stops other local accounts from connecting to it directly. Checked
	// after the key load so vsock-watch (ordered Before= this unit) has had every
	// chance to arm the gate. Advisory only: never fatal, never blocks startup.
	gatePath := cmp.Or(os.Getenv("CERBERUS_VSOCK_WATCH_LSM_STATUS_FILE"), constants.VsockWatchLSMStatusFile)
	gateState, gateErr := readVsockGateState(gatePath)
	if gateState == constants.VsockWatchLSMEnforce {
		slog.Info("startup.vsock_enforced", "path", gatePath)
	} else {
		attrs := []any{
			"state", gateState,
			"path", gatePath,
			"detail", "nothing is known to stop other local accounts from connecting to the enclave's VSOCK port and asking it to sign certificates for any principal; run cerberus-vsock-watch with --lsm-monitor --lsm-enforce (docs/vsock-connect-detection.md §4.6, docs/THREAT-MODEL.md SIGN-1)",
		}
		if gateErr != nil {
			attrs = append(attrs, "error", gateErr)
		}
		slog.Warn("startup.vsock_unenforced", attrs...)
	}

	// --- 4. Initialize LDAP backends (optional) ---
	// One Client per configured backend. Refuse to start if any initial
	// HealthCheck fails: a misconfigured directory is operator error, not
	// a state we want to discover for the first time during a /sign denial.
	// A nil resolver disables LDAP entirely and Authorize behaves as
	// pre-LDAP code did. The clients themselves are also retained so the
	// /health prober (task 7) can poll them.
	var (
		ldapResolver authz.LDAPResolver
		ldapClients  map[string]cerberusldap.Client
		ldapMetrics  *cerberusldap.Metrics
	)
	if len(cfg.LDAP) > 0 {
		ldapMetrics = cerberusldap.NewMetrics(prometheus.DefaultRegisterer)
		ldapClients = make(map[string]cerberusldap.Client, len(cfg.LDAP))
		realmIndex := make(map[string]string, len(cfg.LDAP))
		for _, backend := range cfg.LDAP {
			client, err := cerberusldap.NewClient(backend, cfg.KeytabPath, ldapMetrics)
			if err != nil {
				log.Fatalf("Failed to initialize LDAP backend %q due to invalid configuration", backend.Name)
			}
			probeCtx, probeCancel := context.WithTimeout(context.Background(), backend.Timeout)
			err = client.HealthCheck(probeCtx)
			probeCancel()
			if err != nil {
				log.Fatalf("LDAP backend %q failed initial probe: %v", backend.Name, err)
			}
			ldapClients[backend.Name] = client
			for _, realm := range backend.Realms {
				realmIndex[realm] = backend.Name
			}
		}
		ldapResolver = authz.NewLDAPResolver(ldapClients, realmIndex)
		slog.Info("ldap.startup.ready", "backends", len(ldapClients))
	}

	// Ensure LDAP clients are closed on shutdown (proxy / signer paths
	// already have their own cleanup).
	defer func() {
		for name, c := range ldapClients {
			if err := c.Close(); err != nil {
				slog.Warn("ldap.shutdown.close_failed", "backend", name, "error", err)
			}
		}
	}()

	// --- 4. Initialize Authorizer ---
	authorizer, err := authz.NewCasbinAuthorizer(cfg, ldapResolver)
	if err != nil {
		log.Fatalf("Failed to initialize authorizer: %v", err)
	}

	// --- 4b. Start background enclave health monitor ---
	// /health reads from the cached snapshot this populates, so flooding the
	// unauthenticated /health endpoint can't consume signer capacity needed
	// by /sign — only the monitor's background tick hits VSOCK.
	rootCtx, rootCancel := context.WithCancel(context.Background())
	defer rootCancel()
	healthMonitor := api.NewHealthMonitor(enclaveClient)
	healthMonitor.Start(rootCtx)

	// --- 4c. Start background enclave-resource metrics poller ---
	// Independent of the health monitor: the metrics path samples
	// /proc/stat and /proc/meminfo inside the enclave on a slow cadence
	// (default 15s, override via ENCLAVE_METRICS_INTERVAL) and exposes
	// the snapshot through /metrics. Failed polls do not page anyone —
	// stale metrics are detectable via
	// cerberus_enclave_metrics_last_scrape_timestamp_seconds.
	enclaveMetrics := api.NewEnclaveMetricsCollector(enclaveClient, cfg.EnclaveMetricsInterval)
	if err := prometheus.Register(enclaveMetrics); err != nil {
		log.Fatalf("Failed to register enclave metrics collector: %v", err)
	}
	enclaveMetrics.Start(rootCtx)

	// --- 5. Setup API Server ---
	server, err := api.NewServer(cfg, authenticator, authorizer, enclaveClient, healthMonitor)
	if err != nil {
		log.Fatalf("Failed to initialize API server: %v", err)
	}

	// LDAP health monitor — advisory: /health JSON exposes per-backend
	// state but the top-level status remains gated on the enclave path.
	if len(ldapClients) > 0 {
		ldapMon := api.NewLDAPHealthMonitor(ldapClients, ldapMetrics)
		server.SetLDAPHealth(ldapMon)
		ldapMon.Start(rootCtx)
	}

	// --- 5. Define the HTTP server with authentication middleware ---
	httpServer := &http.Server{
		Addr:              cfg.Listen,
		Handler:           server.Router(), // The router now includes the middleware
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		// WriteTimeout must exceed the per-/sign budget (api.SignTimeout) so a
		// legitimately slow signing round trip is not truncated mid-response:
		// the handler's own context deadline (SignTimeout) governs and aborts
		// observably, while this connection-level write deadline stays a
		// backstop above it. ReadHeaderTimeout/ReadTimeout cover slow-loris on
		// the request side.
		WriteTimeout: api.SignTimeout + 10*time.Second,
		IdleTimeout:  60 * time.Second,
		// Pin the TLS policy explicitly rather than relying on Go's defaults.
		// TLS 1.2 minimum keeps older Kerberos-aware HTTP clients working; the
		// cipher list is restricted to AEAD constructions (TLS 1.3 has its
		// own AEAD-only set and ignores this field).
		TLSConfig: &tls.Config{
			MinVersion:       tls.VersionTLS12,
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
			CipherSuites: []uint16{
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			},
		},
	}

	// --- 5b. Optional plain-HTTP listener for /health and /metrics ---
	// For load balancers and Prometheus scrapers that cannot present the CA's
	// TLS trust. It serves only those two endpoints (see ObservabilityRouter);
	// signing never becomes reachable over cleartext.
	var obsServer *http.Server
	if cfg.ObservabilityHTTP.Enabled {
		obsServer = &http.Server{
			Addr:              cfg.ObservabilityHTTP.Addr(),
			Handler:           server.ObservabilityRouter(),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			// /health reads a cached snapshot and /metrics renders in-process
			// registry state. Neither waits on the enclave, so this listener
			// does not need the SignTimeout-sized write budget the HTTPS
			// server carries.
			WriteTimeout: 10 * time.Second,
			IdleTimeout:  60 * time.Second,
		}
	}

	// --- 6. Start Server with graceful shutdown ---
	// http.Server treats an empty host in Addr (e.g. ":8443") as "all
	// interfaces". Render that as 0.0.0.0:port so operators don't have to
	// decode the missing host themselves.
	displayAddr := cfg.Listen
	if host, port, err := net.SplitHostPort(cfg.Listen); err == nil && host == "" {
		displayAddr = net.JoinHostPort("0.0.0.0", port)
	}
	log.Printf("Server listening on https://%s", displayAddr)

	// SIGINT/SIGTERM cancel sigCtx, which runServers treats as the graceful
	// shutdown request.
	sigCtx, stopSignals := signal.NotifyContext(rootCtx, syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	listeners := []listener{{
		serve: func() error {
			if err := httpServer.ListenAndServeTLS(cfg.TlsCert, cfg.TlsKey); err != nil {
				return fmt.Errorf("https server (cert=%s key=%s): %w", cfg.TlsCert, cfg.TlsKey, err)
			}
			return nil
		},
		shutdown: httpServer.Shutdown,
	}}
	if obsServer != nil {
		log.Printf("Observability listening on http://%s (/health, /metrics)", obsServer.Addr)
		listeners = append(listeners, listener{
			serve: func() error {
				if err := obsServer.ListenAndServe(); err != nil {
					return fmt.Errorf("observability http server (%s): %w", obsServer.Addr, err)
				}
				return nil
			},
			shutdown: obsServer.Shutdown,
		})
	}

	if err := runServers(sigCtx, shutdownGrace, listeners...); err != nil {
		log.Fatalf("Server error: %v", err)
	}
}

// listener is one long-running server: serve blocks until the server stops,
// shutdown asks it to stop gracefully.
type listener struct {
	serve    func() error
	shutdown func(context.Context) error
}

// runServers runs every listener until ctx is canceled or one of them fails,
// then shuts all of them down within grace and returns the first real error.
// Without the fan-out on failure, a surviving listener would keep the process
// alive (and a cleartext /health answering "healthy") after the HTTPS server
// died, and the original error would never be logged.
func runServers(ctx context.Context, grace time.Duration, listeners ...listener) error {
	g, gctx := errgroup.WithContext(ctx)

	for _, l := range listeners {
		g.Go(func() error {
			if err := l.serve(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		})
	}

	g.Go(func() error {
		<-gctx.Done()
		// The cause is the signal (via NotifyContext) or the failing listener's
		// error; either way operators need to see that draining has started.
		log.Printf("Stopping listeners (%v) — draining connections (deadline %s)", context.Cause(gctx), grace)
		// Detach from gctx: it is already canceled, and the drain budget
		// must not be cut short by that.
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(gctx), grace)
		defer cancel()
		// Best-effort for all but the first listener, so a failure closing
		// one cannot keep another from being stopped; the first listener is
		// the signing one and its drain error is the one worth returning.
		var first error
		for i, l := range listeners {
			if err := l.shutdown(shutdownCtx); err != nil && i == 0 {
				first = err
			}
		}
		return first
	})

	return g.Wait()
}
