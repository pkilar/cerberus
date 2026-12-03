// Package keyload drives the host-mediated CA-key load. The enclave has no
// network, so rather than proxy its KMS traffic, the host performs the KMS
// Decrypt itself with its own instance-role credentials and the enclave's
// attestation document. KMS encrypts the plaintext to the enclave's attestation
// public key (CiphertextForRecipient), so the host never sees the plaintext CA
// key — only the enclave can open the envelope.
package keyload

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/smithy-go"

	"github.com/pkilar/cerberus/messages"
	"github.com/pkilar/cerberus/ssh-cert-api/internal/enclave"
)

// KMSDecrypter performs an attested KMS Decrypt on behalf of the enclave: given
// the KMS ciphertext blob and the enclave's attestation document, it returns the
// CiphertextForRecipient (a CMS envelope only the enclave can open).
type KMSDecrypter interface {
	// DecryptForEnclave also returns the ARN of the KMS key that decrypted the blob
	// (DecryptOutput.KeyId), which the policy canary pins its own Decrypt to.
	DecryptForEnclave(ctx context.Context, ciphertextBlob, attestationDocument []byte) (ciphertextForRecipient []byte, keyID string, err error)
	// DecryptPlain is an ordinary Decrypt with NO Recipient. It exists only for the
	// policy canary and must never be given the CA-key ciphertext.
	DecryptPlain(ctx context.Context, keyID string, ciphertextBlob []byte) ([]byte, error)
}

// accessDeniedCode is the error code KMS returns when the key policy denies the
// caller. The KMS SDK does not model it, so it surfaces as a
// *smithy.GenericAPIError carrying this code (not a typed error).
const accessDeniedCode = "AccessDeniedException"

var (
	// errCanaryDecrypted: a Decrypt with no attestation Recipient succeeded, so the
	// key policy does not require attestation and the host could read the CA key.
	errCanaryDecrypted = errors.New("KMS policy canary was decrypted without attestation: the key policy allows non-attested Decrypt")
	// errCanaryInconclusive: the canary call failed for any reason other than a
	// policy denial, so the policy was not verified. Fail closed.
	errCanaryInconclusive = errors.New("KMS policy canary check inconclusive")
	// errCanaryNoKeyID: the attested Decrypt reported no KeyId to pin the canary to.
	errCanaryNoKeyID = errors.New("KMS policy canary check inconclusive: attested Decrypt returned no KeyId")
	// errCanaryUnattestedLoad: the enclave loaded the CA key itself (development
	// path), which means a non-attested KMS Decrypt of the CA key succeeded.
	errCanaryUnattestedLoad = errors.New("KMS policy canary configured, but the enclave loaded the CA key without attestation")
)

// Option configures Run.
type Option func(*options)

type options struct{ canary []byte }

// WithPolicyCanary enables the startup KMS-policy check using ciphertext
// encrypted under the same CMK as the CA key (and nothing else).
func WithPolicyCanary(ciphertext []byte) Option {
	return func(o *options) { o.canary = ciphertext }
}

// Run executes the Begin→(KMS)→Complete handshake. On the development path
// (enclave without /dev/nsm) the enclave decrypts the key itself and reports
// Loaded=true, so no KMS call or CompleteKeyLoad is needed.
//
// With WithPolicyCanary, a plain (non-attested) Decrypt of the canary runs after
// the attested decrypt and before CompleteKeyLoad. Anything but an
// AccessDeniedException aborts the load: CompleteKeyLoad is never sent.
func Run(ctx context.Context, signer enclave.Signer, kmsDecrypter KMSDecrypter, opts ...Option) error {
	var o options
	for _, opt := range opts {
		opt(&o)
	}

	begin, err := signer.BeginKeyLoad(ctx, &messages.BeginKeyLoadRequest{})
	if err != nil {
		return fmt.Errorf("begin key load: %w", err)
	}
	if begin == nil {
		return errors.New("enclave returned a nil BeginKeyLoad response")
	}
	if begin.Loaded {
		// Development enclave decrypted the key itself; nothing more to do.
		// That load was a plain, non-attested KMS Decrypt of the CA key. With a
		// canary configured the operator asked for proof that the key policy
		// denies exactly that; the dev path proves the opposite.
		if o.canary != nil {
			slog.Error("keyload.canary.unattested_load",
				"detail", "enclave loaded the CA key itself without attestation, so a non-attested KMS Decrypt succeeded; refusing to start (unset KMS_POLICY_CANARY_PATH for development enclaves)")
			return errCanaryUnattestedLoad
		}
		return nil
	}
	if len(begin.AttestationDocument) == 0 || len(begin.CiphertextBlob) == 0 {
		return errors.New("enclave returned neither a loaded signer nor an attestation document + ciphertext")
	}

	ciphertextForRecipient, keyID, err := kmsDecrypter.DecryptForEnclave(ctx, begin.CiphertextBlob, begin.AttestationDocument)
	if err != nil {
		return fmt.Errorf("host-mediated KMS decrypt: %w", err)
	}
	if o.canary != nil {
		if err := checkPolicyCanary(ctx, kmsDecrypter, keyID, o.canary); err != nil {
			return err
		}
	}

	complete, err := signer.CompleteKeyLoad(ctx, &messages.CompleteKeyLoadRequest{CiphertextForRecipient: ciphertextForRecipient})
	if err != nil {
		return fmt.Errorf("complete key load: %w", err)
	}
	if complete == nil {
		return errors.New("enclave returned a nil CompleteKeyLoad response")
	}
	if !complete.Success {
		return errors.New("enclave reported CA key load did not succeed")
	}
	return nil
}

// checkPolicyCanary proves the key policy denies a plain Decrypt. The canary is
// a throwaway ciphertext under the same CMK as the CA key; keyID (from the
// attested decrypt) is passed so KMS rejects a canary under any other key with
// IncorrectKeyException instead of letting it vouch for a different policy.
func checkPolicyCanary(ctx context.Context, d KMSDecrypter, keyID string, canary []byte) error {
	if keyID == "" {
		slog.Error("keyload.canary.inconclusive",
			"detail", "KMS returned no KeyId for the attested Decrypt, so the canary cannot be pinned to the CA key")
		return errCanaryNoKeyID
	}
	plaintext, err := d.DecryptPlain(ctx, keyID, canary)
	if err == nil {
		// Success, however much plaintext came back, means no attestation was required.
		clear(plaintext)
		slog.Error("keyload.canary.decrypted",
			"key_id", keyID,
			"detail", "KMS decrypted the canary WITHOUT an attestation Recipient: the key policy lets this host (or anyone holding its role) "+
				"decrypt the CA key in the clear. Refusing to load the CA key. Fix the key policy to deny non-attested Decrypt; "+
				"see docs/kms-attestation-policy.md")
		return errCanaryDecrypted
	}
	if apiErr, ok := errors.AsType[smithy.APIError](err); ok && apiErr.ErrorCode() == accessDeniedCode {
		slog.Info("keyload.canary.denied", "key_id", keyID,
			"detail", "KMS denied a non-attested Decrypt of the canary, as the key policy should")
		return nil
	}
	slog.Error("keyload.canary.inconclusive", "key_id", keyID, "error", err,
		"detail", "the canary Decrypt failed for a reason other than a policy denial, so the key policy was NOT verified; "+
			"refusing to load the CA key. See docs/kms-attestation-policy.md")
	return fmt.Errorf("%w: %w", errCanaryInconclusive, err)
}

// awsDecrypter is the production KMSDecrypter. It uses the host's own network and
// AWS credential chain (the EC2 instance role).
type awsDecrypter struct{ client kmsAPI }

// kmsAPI is the slice of *kms.Client that awsDecrypter uses.
type kmsAPI interface {
	Decrypt(ctx context.Context, in *kms.DecryptInput, optFns ...func(*kms.Options)) (*kms.DecryptOutput, error)
}

// NewAWSDecrypter builds a KMSDecrypter backed by AWS KMS in the given region.
func NewAWSDecrypter(ctx context.Context, region string) (KMSDecrypter, error) {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region))
	if err != nil {
		return nil, fmt.Errorf("failed to load AWS config: %w", err)
	}
	return awsDecrypter{client: kms.NewFromConfig(cfg)}, nil
}

func (d awsDecrypter) DecryptPlain(ctx context.Context, keyID string, ciphertextBlob []byte) ([]byte, error) {
	out, err := d.client.Decrypt(ctx, &kms.DecryptInput{
		CiphertextBlob: ciphertextBlob,
		KeyId:          &keyID,
		// Deliberately no Recipient: this call must look like any non-attested Decrypt.
	})
	if err != nil {
		return nil, fmt.Errorf("KMS Decrypt (plain) failed: %w", err)
	}
	return out.Plaintext, nil
}

func (d awsDecrypter) DecryptForEnclave(ctx context.Context, ciphertextBlob, attestationDocument []byte) ([]byte, string, error) {
	out, err := d.client.Decrypt(ctx, &kms.DecryptInput{
		CiphertextBlob: ciphertextBlob,
		Recipient: &types.RecipientInfo{
			AttestationDocument:    attestationDocument,
			KeyEncryptionAlgorithm: types.KeyEncryptionMechanismRsaesOaepSha256,
		},
	})
	if err != nil {
		return nil, "", fmt.Errorf("KMS Decrypt failed: %w", err)
	}
	if len(out.CiphertextForRecipient) == 0 {
		return nil, "", errors.New("KMS returned empty CiphertextForRecipient despite Recipient being set")
	}
	return out.CiphertextForRecipient, aws.ToString(out.KeyId), nil
}
