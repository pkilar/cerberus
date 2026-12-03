package keyload

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/smithy-go"

	"github.com/pkilar/cerberus/messages"
)

// fakeSigner implements just enough of enclave.Signer for keyload.Run. The
// unused interface methods are present so it satisfies enclave.Signer.
type fakeSigner struct {
	begin       *messages.BeginKeyLoadResponse
	beginErr    error
	complete    *messages.CompleteKeyLoadResponse
	completeErr error

	gotCiphertextForRecipient []byte
	completeCalled            bool
}

func (f *fakeSigner) SignPublicKey(context.Context, *messages.EnclaveSigningRequest) (string, error) {
	return "", errors.New("unused")
}
func (f *fakeSigner) Ping(context.Context) (*messages.PingResponse, error) {
	return nil, errors.New("unused")
}
func (f *fakeSigner) GetEnclaveMetrics(context.Context) (*messages.EnclaveMetricsResponse, error) {
	return nil, errors.New("unused")
}
func (f *fakeSigner) Close() error { return nil }
func (f *fakeSigner) BeginKeyLoad(context.Context, *messages.BeginKeyLoadRequest) (*messages.BeginKeyLoadResponse, error) {
	return f.begin, f.beginErr
}
func (f *fakeSigner) CompleteKeyLoad(_ context.Context, req *messages.CompleteKeyLoadRequest) (*messages.CompleteKeyLoadResponse, error) {
	f.completeCalled = true
	f.gotCiphertextForRecipient = req.CiphertextForRecipient
	return f.complete, f.completeErr
}

type fakeKMS struct {
	out     []byte
	keyID   string
	err     error
	gotBlob []byte
	gotDoc  []byte
	called  bool

	// decrypt is the hook behind DecryptPlain (the canary's plain Decrypt).
	decrypt    func(ctx context.Context, keyID string, blob []byte) ([]byte, error)
	plainCalls int
	plainKeyID string
	plainBlob  []byte
}

func (k *fakeKMS) DecryptForEnclave(_ context.Context, blob, doc []byte) ([]byte, string, error) {
	k.called = true
	k.gotBlob = blob
	k.gotDoc = doc
	return k.out, k.keyID, k.err
}

func (k *fakeKMS) DecryptPlain(ctx context.Context, keyID string, blob []byte) ([]byte, error) {
	k.plainCalls++
	k.plainKeyID = keyID
	k.plainBlob = blob
	if k.decrypt == nil {
		return nil, errors.New("fakeKMS: DecryptPlain called without a hook")
	}
	return k.decrypt(ctx, keyID, blob)
}

func TestRun_DevPath_LoadedSkipsKMS(t *testing.T) {
	signer := &fakeSigner{begin: &messages.BeginKeyLoadResponse{Loaded: true}}
	kms := &fakeKMS{}
	if err := Run(t.Context(), signer, kms); err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	if kms.called {
		t.Error("KMS must not be called on the dev (Loaded) path")
	}
	if signer.completeCalled {
		t.Error("CompleteKeyLoad must not be called on the dev path")
	}
}

func TestRun_AttestedPath_HappyPath(t *testing.T) {
	signer := &fakeSigner{
		begin:    &messages.BeginKeyLoadResponse{AttestationDocument: []byte("doc"), CiphertextBlob: []byte("blob")},
		complete: &messages.CompleteKeyLoadResponse{Success: true},
	}
	kms := &fakeKMS{out: []byte("cms-envelope")}
	if err := Run(t.Context(), signer, kms); err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	if string(kms.gotBlob) != "blob" || string(kms.gotDoc) != "doc" {
		t.Errorf("KMS received blob=%q doc=%q", kms.gotBlob, kms.gotDoc)
	}
	if string(signer.gotCiphertextForRecipient) != "cms-envelope" {
		t.Errorf("CompleteKeyLoad received %q", signer.gotCiphertextForRecipient)
	}
}

func TestRun_AttestedPath_MissingFields(t *testing.T) {
	signer := &fakeSigner{begin: &messages.BeginKeyLoadResponse{AttestationDocument: []byte("doc")}} // no ciphertext
	if err := Run(t.Context(), signer, &fakeKMS{}); err == nil {
		t.Fatal("expected error when ciphertext blob is missing")
	}
}

func TestRun_KMSError(t *testing.T) {
	signer := &fakeSigner{begin: &messages.BeginKeyLoadResponse{AttestationDocument: []byte("doc"), CiphertextBlob: []byte("blob")}}
	kms := &fakeKMS{err: errors.New("AccessDenied")}
	if err := Run(t.Context(), signer, kms); err == nil {
		t.Fatal("expected error when KMS decrypt fails")
	}
}

func TestRun_CompleteNotSuccessful(t *testing.T) {
	signer := &fakeSigner{
		begin:    &messages.BeginKeyLoadResponse{AttestationDocument: []byte("doc"), CiphertextBlob: []byte("blob")},
		complete: &messages.CompleteKeyLoadResponse{Success: false},
	}
	kms := &fakeKMS{out: []byte("cms-envelope")}
	if err := Run(t.Context(), signer, kms); err == nil {
		t.Fatal("expected error when enclave reports load did not succeed")
	}
}

func TestRun_BeginError(t *testing.T) {
	signer := &fakeSigner{beginErr: errors.New("vsock dial failed")}
	if err := Run(t.Context(), signer, &fakeKMS{}); err == nil {
		t.Fatal("expected error when BeginKeyLoad fails")
	}
}

func TestRun_NilBegin(t *testing.T) {
	// A misbehaving signer that returns (nil, nil) must not panic Run.
	signer := &fakeSigner{begin: nil}
	if err := Run(t.Context(), signer, &fakeKMS{}); err == nil {
		t.Fatal("expected error when BeginKeyLoad returns a nil response")
	}
}

func TestRun_NilComplete(t *testing.T) {
	// CompleteKeyLoad returning (nil, nil) on the attested path must not panic.
	signer := &fakeSigner{
		begin:    &messages.BeginKeyLoadResponse{AttestationDocument: []byte("doc"), CiphertextBlob: []byte("blob")},
		complete: nil,
	}
	kms := &fakeKMS{out: []byte("cms-envelope")}
	if err := Run(t.Context(), signer, kms); err == nil {
		t.Fatal("expected error when CompleteKeyLoad returns a nil response")
	}
}

// ---- policy canary -------------------------------------------------------

const testKeyARN = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"

// logRecord is one captured slog record.
type logRecord struct {
	level slog.Level
	msg   string
}

type recorder struct {
	mu   sync.Mutex
	recs []logRecord
}

func (r *recorder) Enabled(context.Context, slog.Level) bool { return true }
func (r *recorder) Handle(_ context.Context, rec slog.Record) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.recs = append(r.recs, logRecord{rec.Level, rec.Message})
	return nil
}
func (r *recorder) WithAttrs([]slog.Attr) slog.Handler { return r }
func (r *recorder) WithGroup(string) slog.Handler      { return r }

// has reports whether an event with the exact name and level was logged.
func (r *recorder) has(level slog.Level, msg string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Contains(r.recs, logRecord{level, msg})
}

// captureLogs swaps slog's default logger for the test. Tests using it must
// not run in parallel.
func captureLogs(t *testing.T) *recorder {
	t.Helper()
	rec := &recorder{}
	prev := slog.Default()
	slog.SetDefault(slog.New(rec))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return rec
}

var canaryBytes = []byte("canary-ciphertext")

func attestedSigner() *fakeSigner {
	return &fakeSigner{
		begin:    &messages.BeginKeyLoadResponse{AttestationDocument: []byte("doc"), CiphertextBlob: []byte("blob")},
		complete: &messages.CompleteKeyLoadResponse{Success: true},
	}
}

func canaryKMS(decrypt func(context.Context, string, []byte) ([]byte, error)) *fakeKMS {
	return &fakeKMS{out: []byte("cms-envelope"), keyID: testKeyARN, decrypt: decrypt}
}

// kmsErr mimics how the real SDK surfaces an error: wrapped by awsDecrypter's
// "%w" and, for codes KMS does not model, a *smithy.GenericAPIError.
func kmsErr(inner error) error { return fmt.Errorf("KMS Decrypt failed: %w", inner) }

func TestCanary_Denied_ContinuesToComplete(t *testing.T) {
	rec := captureLogs(t)
	signer := attestedSigner()
	kmsFake := canaryKMS(func(context.Context, string, []byte) ([]byte, error) {
		return nil, kmsErr(&smithy.GenericAPIError{Code: "AccessDeniedException", Message: "denied"})
	})
	if err := Run(t.Context(), signer, kmsFake, WithPolicyCanary(canaryBytes)); err != nil {
		t.Fatalf("Run returned error for a denied canary: %v", err)
	}
	if !signer.completeCalled {
		t.Error("CompleteKeyLoad must be sent when the canary is denied")
	}
	if !rec.has(slog.LevelInfo, "keyload.canary.denied") {
		t.Errorf("missing Info keyload.canary.denied; got %v", rec.recs)
	}
}

func TestCanary_Decrypted_RefusesAndZeroizes(t *testing.T) {
	rec := captureLogs(t)
	signer := attestedSigner()
	plaintext := []byte("super-secret-canary-plaintext")
	kmsFake := canaryKMS(func(context.Context, string, []byte) ([]byte, error) { return plaintext, nil })
	err := Run(t.Context(), signer, kmsFake, WithPolicyCanary(canaryBytes))
	if !errors.Is(err, errCanaryDecrypted) {
		t.Fatalf("want errCanaryDecrypted, got %v", err)
	}
	if signer.completeCalled {
		t.Error("CompleteKeyLoad must NOT be sent when a non-attested Decrypt succeeded")
	}
	if want := make([]byte, len(plaintext)); !bytes.Equal(plaintext, want) {
		t.Errorf("canary plaintext was not zeroed: %q", plaintext)
	}
	if !rec.has(slog.LevelError, "keyload.canary.decrypted") {
		t.Errorf("missing Error keyload.canary.decrypted; got %v", rec.recs)
	}
}

// A successful Decrypt is a policy hole even if KMS returned an empty
// plaintext: success, not plaintext length, is the signal.
func TestCanary_Decrypted_EmptyPlaintextStillRefuses(t *testing.T) {
	signer := attestedSigner()
	kmsFake := canaryKMS(func(context.Context, string, []byte) ([]byte, error) { return nil, nil })
	err := Run(t.Context(), signer, kmsFake, WithPolicyCanary(canaryBytes))
	if !errors.Is(err, errCanaryDecrypted) {
		t.Fatalf("want errCanaryDecrypted, got %v", err)
	}
	if signer.completeCalled {
		t.Error("CompleteKeyLoad must NOT be sent")
	}
}

func TestCanary_Inconclusive_FailsClosed(t *testing.T) {
	tests := []struct {
		name  string
		cause error
	}{
		{"incorrect key", &types.IncorrectKeyException{}},
		{"throttling", &smithy.GenericAPIError{Code: "ThrottlingException", Message: "slow down"}},
		{"network", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("i/o timeout")}},
		// Only KMS's exact code counts as a denial; an S3-style code must not.
		{"lookalike access denied code", &smithy.GenericAPIError{Code: "AccessDenied"}},
		{"other KMS error", &types.DisabledException{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := captureLogs(t)
			signer := attestedSigner()
			kmsFake := canaryKMS(func(context.Context, string, []byte) ([]byte, error) { return nil, kmsErr(tc.cause) })
			err := Run(t.Context(), signer, kmsFake, WithPolicyCanary(canaryBytes))
			if !errors.Is(err, errCanaryInconclusive) {
				t.Fatalf("want errCanaryInconclusive, got %v", err)
			}
			if errors.Is(err, errCanaryDecrypted) {
				t.Errorf("an inconclusive canary must not be reported as decrypted: %v", err)
			}
			if !errors.Is(err, tc.cause) {
				t.Errorf("the underlying cause must stay in the chain; got %v", err)
			}
			if signer.completeCalled {
				t.Error("CompleteKeyLoad must NOT be sent when the canary is inconclusive")
			}
			if !rec.has(slog.LevelError, "keyload.canary.inconclusive") {
				t.Errorf("missing Error keyload.canary.inconclusive; got %v", rec.recs)
			}
		})
	}
}

func TestCanary_NotConfigured_NoCanaryCall(t *testing.T) {
	signer := attestedSigner()
	kmsFake := &fakeKMS{out: []byte("cms-envelope")} // empty KeyId is fine without a canary
	if err := Run(t.Context(), signer, kmsFake); err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	if kmsFake.plainCalls != 0 {
		t.Errorf("canary Decrypt called %d times with no canary configured", kmsFake.plainCalls)
	}
	if !signer.completeCalled || string(signer.gotCiphertextForRecipient) != "cms-envelope" {
		t.Errorf("Complete not sent as before: called=%v got=%q", signer.completeCalled, signer.gotCiphertextForRecipient)
	}
}

func TestCanary_EmptyKeyID_Refuses(t *testing.T) {
	signer := attestedSigner()
	kmsFake := canaryKMS(func(context.Context, string, []byte) ([]byte, error) {
		return nil, kmsErr(&smithy.GenericAPIError{Code: "AccessDeniedException"})
	})
	kmsFake.keyID = ""
	err := Run(t.Context(), signer, kmsFake, WithPolicyCanary(canaryBytes))
	if !errors.Is(err, errCanaryNoKeyID) {
		t.Fatalf("want errCanaryNoKeyID, got %v", err)
	}
	if kmsFake.plainCalls != 0 {
		t.Error("the canary must not run without a key id to pin it to")
	}
	if signer.completeCalled {
		t.Error("CompleteKeyLoad must NOT be sent")
	}
}

func TestCanary_CallCarriesAttestedKeyIDAndPrecedesComplete(t *testing.T) {
	signer := attestedSigner()
	var completeSeen bool
	kmsFake := canaryKMS(func(context.Context, string, []byte) ([]byte, error) {
		completeSeen = signer.completeCalled
		return nil, kmsErr(&smithy.GenericAPIError{Code: "AccessDeniedException"})
	})
	if err := Run(t.Context(), signer, kmsFake, WithPolicyCanary(canaryBytes)); err != nil {
		t.Fatal(err)
	}
	if kmsFake.plainCalls != 1 {
		t.Fatalf("want exactly one canary call, got %d", kmsFake.plainCalls)
	}
	if kmsFake.plainKeyID != testKeyARN {
		t.Errorf("canary KeyId = %q, want the attested call's %q", kmsFake.plainKeyID, testKeyARN)
	}
	if !bytes.Equal(kmsFake.plainBlob, canaryBytes) {
		t.Errorf("canary decrypted %q, want the canary bytes", kmsFake.plainBlob)
	}
	if bytes.Equal(kmsFake.plainBlob, kmsFake.gotBlob) {
		t.Error("the canary call must never be handed the CA-key ciphertext")
	}
	if completeSeen {
		t.Error("the canary must run BEFORE CompleteKeyLoad")
	}
}

// TestCanary_DevPath_Refuses: on the development path the "enclave" decrypted
// the CA key itself with a plain, non-attested KMS Decrypt. With a canary
// configured the operator has asked for proof that the key policy denies exactly
// that, and the dev path is proof that it does not, so the load must fail.
func TestCanary_DevPath_Refuses(t *testing.T) {
	rec := captureLogs(t)
	signer := &fakeSigner{begin: &messages.BeginKeyLoadResponse{Loaded: true}}
	kmsFake := &fakeKMS{}
	err := Run(t.Context(), signer, kmsFake, WithPolicyCanary(canaryBytes))
	if !errors.Is(err, errCanaryUnattestedLoad) {
		t.Fatalf("want errCanaryUnattestedLoad, got %v", err)
	}
	if kmsFake.plainCalls != 0 || kmsFake.called {
		t.Error("no KMS call is expected on the dev path")
	}
	if !rec.has(slog.LevelError, "keyload.canary.unattested_load") {
		t.Errorf("missing Error keyload.canary.unattested_load; got %v", rec.recs)
	}
}

func TestDevPath_WithoutCanaryStillLoads(t *testing.T) {
	signer := &fakeSigner{begin: &messages.BeginKeyLoadResponse{Loaded: true}}
	if err := Run(t.Context(), signer, &fakeKMS{}); err != nil {
		t.Fatalf("dev path without a canary must keep working: %v", err)
	}
}

// ---- awsDecrypter against a fake KMS client ------------------------------

type fakeKMSClient struct {
	in  *kms.DecryptInput
	out *kms.DecryptOutput
	err error
}

func (f *fakeKMSClient) Decrypt(_ context.Context, in *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	f.in = in
	return f.out, f.err
}

func TestAWSDecrypter_Attested_ReturnsKeyID(t *testing.T) {
	arn := testKeyARN
	c := &fakeKMSClient{out: &kms.DecryptOutput{CiphertextForRecipient: []byte("env"), KeyId: &arn}}
	got, keyID, err := awsDecrypter{client: c}.DecryptForEnclave(t.Context(), []byte("blob"), []byte("doc"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "env" || keyID != testKeyARN {
		t.Errorf("got (%q, %q), want (env, %s)", got, keyID, testKeyARN)
	}
	if c.in.Recipient == nil || string(c.in.Recipient.AttestationDocument) != "doc" {
		t.Errorf("attested call must carry the attestation document as Recipient: %+v", c.in.Recipient)
	}
}

func TestAWSDecrypter_Attested_MissingKeyIDIsEmpty(t *testing.T) {
	c := &fakeKMSClient{out: &kms.DecryptOutput{CiphertextForRecipient: []byte("env")}}
	_, keyID, err := awsDecrypter{client: c}.DecryptForEnclave(t.Context(), []byte("blob"), []byte("doc"))
	if err != nil {
		t.Fatal(err)
	}
	if keyID != "" {
		t.Errorf("keyID = %q, want empty when KMS omitted KeyId", keyID)
	}
}

func TestAWSDecrypter_Plain_PinsKeyIDAndSendsNoRecipient(t *testing.T) {
	c := &fakeKMSClient{out: &kms.DecryptOutput{Plaintext: []byte("p")}}
	got, err := awsDecrypter{client: c}.DecryptPlain(t.Context(), testKeyARN, canaryBytes)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "p" {
		t.Errorf("plaintext = %q", got)
	}
	if c.in.Recipient != nil {
		t.Errorf("the canary Decrypt must carry NO Recipient, got %+v", c.in.Recipient)
	}
	if c.in.KeyId == nil || *c.in.KeyId != testKeyARN {
		t.Errorf("KeyId = %v, want %s", c.in.KeyId, testKeyARN)
	}
	if !bytes.Equal(c.in.CiphertextBlob, canaryBytes) {
		t.Errorf("CiphertextBlob = %q", c.in.CiphertextBlob)
	}
}

func TestAWSDecrypter_Plain_ErrorKeepsAPICode(t *testing.T) {
	c := &fakeKMSClient{err: &smithy.OperationError{
		ServiceID: "KMS", OperationName: "Decrypt",
		Err: &smithy.GenericAPIError{Code: "AccessDeniedException"},
	}}
	_, err := awsDecrypter{client: c}.DecryptPlain(t.Context(), testKeyARN, canaryBytes)
	apiErr, ok := errors.AsType[smithy.APIError](err)
	if !ok || apiErr.ErrorCode() != "AccessDeniedException" {
		t.Fatalf("API error code lost through wrapping: %v", err)
	}
}
