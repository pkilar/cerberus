package attestation

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"

	"github.com/pkilar/nitro-enclaves-sdk-go/nsm"
)

// keySequence returns a newKey func that hands out keys in order and keeps
// returning the final one once the list is exhausted. It never wraps back to
// an earlier key, so an envelope built for keys[0] can only ever be opened by
// the provider's initial key.
func keySequence(keys ...*rsa.PrivateKey) func() (*rsa.PrivateKey, error) {
	var mu sync.Mutex
	next := 0
	return func() (*rsa.PrivateKey, error) {
		mu.Lock()
		defer mu.Unlock()
		k := keys[min(next, len(keys)-1)]
		next++
		return k, nil
	}
}

func sameKey(a, b *rsa.PrivateKey) bool { return a != nil && b != nil && a.N.Cmp(b.N) == 0 }

// TestDecryptCMSEnvelope_KeyIsSingleUse is the core of the CBC padding-oracle
// fix: every decrypt attempt consumes the attestation RSA key, whatever the
// outcome, so a host that kept the genuine envelope cannot replay it (or a
// forged variant of it) against the same key.
//
// It fails if DecryptCMSEnvelope stops rotating p.rsaKey (the pre-fix code
// reused one key for the process lifetime).
func TestDecryptCMSEnvelope_KeyIsSingleUse(t *testing.T) {
	t.Parallel()
	k0, k1, k2 := newTestKey(t), newTestKey(t), newTestKey(t)
	secret := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsecret\n-----END OPENSSH PRIVATE KEY-----\n")

	// tamper breaks the RSA-OAEP key transport deterministically (flipping a
	// ciphertext byte would only fail PKCS#7 padding 255 times out of 256).
	tamper := func(env []byte) []byte {
		out := bytes.Clone(env)
		i := bytes.Index(out, []byte{0x04, 0x82, 0x01, 0x00}) // OCTET STRING(256): the wrapped CEK
		if i < 0 {
			t.Fatal("wrapped CEK not found in fixture")
		}
		out[i+4+10] ^= 0xff
		return out
	}

	tests := []struct {
		name    string
		input   func(genuine []byte) []byte
		wantErr bool
	}{
		{"tampered envelope", tamper, true},
		{"genuine envelope", func(g []byte) []byte { return g }, false},
		{"garbage", func([]byte) []byte { return []byte{0x30, 0x80} }, true},
		{"oversize", func([]byte) []byte { return make([]byte, maxCMSEnvelopeBytes+1) }, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := &Provider{rsaKey: k0, newKey: keySequence(k1, k2)}
			genuine := buildCMSEnvelope(t, &k0.PublicKey, secret, formDER)

			_, err := p.DecryptCMSEnvelope(tt.input(genuine))
			if (err != nil) != tt.wantErr {
				t.Fatalf("first decrypt: err = %v, wantErr %v", err, tt.wantErr)
			}
			if sameKey(p.rsaKey, k0) {
				t.Fatal("the attestation key was not rotated after a decrypt attempt")
			}
			if !sameKey(p.rsaKey, k1) {
				t.Fatal("the attestation key was not replaced by the freshly generated key")
			}

			// The host kept the genuine envelope. It was built for the consumed key.
			if got, err := p.DecryptCMSEnvelope(genuine); err == nil {
				t.Fatalf("genuine envelope decrypted after its key was consumed: %q", got)
			}
			if !sameKey(p.rsaKey, k2) {
				t.Fatal("the attestation key was not rotated after the second decrypt attempt")
			}
		})
	}
}

// TestDecryptCMSEnvelope_RotationFailureFailsClosed: if the replacement key
// cannot be generated, the provider stops serving rather than keep a consumed
// key. Later Begin (GenerateAttestationDoc) and Complete (DecryptCMSEnvelope)
// calls fail through the nil-key checks.
func TestDecryptCMSEnvelope_RotationFailureFailsClosed(t *testing.T) {
	t.Parallel()
	k0 := newTestKey(t)
	device := &fakeNSM{reply: fromHex(t, replyAttestation)}
	errKeygen := errors.New("entropy source unavailable")
	p := &Provider{
		session: nsm.NewSession(device),
		rsaKey:  k0,
		newKey:  func() (*rsa.PrivateKey, error) { return nil, errKeygen },
	}
	if !p.IsAvailable() {
		t.Fatal("precondition: provider should start available")
	}

	genuine := buildCMSEnvelope(t, &k0.PublicKey, []byte("hello"), formDER)
	if _, err := p.DecryptCMSEnvelope(genuine); err != nil {
		t.Fatalf("the decrypt itself should still succeed: %v", err)
	}

	if p.IsAvailable() {
		t.Error("IsAvailable: got true after a failed rotation")
	}
	if _, err := p.DecryptCMSEnvelope(genuine); err == nil {
		t.Error("DecryptCMSEnvelope succeeded with no usable key")
	}
	if doc, err := p.GenerateAttestationDoc(); err == nil {
		t.Errorf("GenerateAttestationDoc returned %x with no usable key", doc)
	}
	if len(device.requests) != 0 {
		t.Errorf("the NSM got %d requests after a failed rotation, want none", len(device.requests))
	}
}

// TestDecryptCMSEnvelope_RotationReturningNilKeyFailsClosed guards against a
// newKey that reports success but yields no key.
func TestDecryptCMSEnvelope_RotationReturningNilKeyFailsClosed(t *testing.T) {
	t.Parallel()
	k0 := newTestKey(t)
	p := &Provider{rsaKey: k0, newKey: func() (*rsa.PrivateKey, error) { return nil, nil }}
	_, _ = p.DecryptCMSEnvelope(buildCMSEnvelope(t, &k0.PublicKey, []byte("x"), formDER))
	if p.rsaKey != nil {
		t.Fatal("a nil replacement key must leave the provider without a key")
	}
}

// TestGenerateAttestationDoc_FollowsRotation: the document must vouch for the
// provider's *current* public key, the one the next decrypt will use.
func TestGenerateAttestationDoc_FollowsRotation(t *testing.T) {
	t.Parallel()
	k0, k1 := newTestKey(t), newTestKey(t)
	device := &fakeNSM{reply: fromHex(t, replyAttestation)}
	p := &Provider{session: nsm.NewSession(device), rsaKey: k0, newKey: keySequence(k1)}

	if _, err := p.DecryptCMSEnvelope([]byte{0x30}); err == nil {
		t.Fatal("garbage unexpectedly decrypted")
	}
	if _, err := p.GenerateAttestationDoc(); err != nil {
		t.Fatalf("GenerateAttestationDoc: %v", err)
	}
	req := device.requests[0]
	if !bytes.Contains(req, k1.N.Bytes()) {
		t.Error("attestation request does not carry the rotated key's public half")
	}
	if bytes.Contains(req, k0.N.Bytes()) {
		t.Error("attestation request still carries the consumed key's public half")
	}
}

// TestDecryptCMSEnvelope_ConcurrentCallsAreRaceFree exercises the mutex under
// -race: Begin-style reads and Complete-style decrypts interleave freely.
func TestDecryptCMSEnvelope_ConcurrentCallsAreRaceFree(t *testing.T) {
	t.Parallel()
	k0 := newTestKey(t)
	device := &fakeNSM{reply: fromHex(t, replyAttestation)}
	p := &Provider{session: nsm.NewSession(device), rsaKey: k0, newKey: func() (*rsa.PrivateKey, error) { return k0, nil }}
	genuine := buildCMSEnvelope(t, &k0.PublicKey, []byte("hello"), formDER)

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { _, _ = p.DecryptCMSEnvelope(genuine) })
		wg.Go(func() { _ = p.IsAvailable() })
	}
	wg.Wait()
}

// --- Padding-oracle regression (ported from the original proof of concept) ---

// kmsEmit plays KMS: it returns the wrapped CEK, IV and ciphertext, all of
// which the host that relays the envelope can see and keep.
func kmsEmit(t *testing.T, pub *rsa.PublicKey, pt []byte) (wrapped, iv, ct []byte) {
	t.Helper()
	cek := make([]byte, 32)
	iv = make([]byte, 16)
	if _, err := rand.Read(cek); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(iv); err != nil {
		t.Fatal(err)
	}
	pad := aes.BlockSize - len(pt)%aes.BlockSize
	padded := append(bytes.Clone(pt), bytes.Repeat([]byte{byte(pad)}, pad)...)
	b, err := aes.NewCipher(cek)
	if err != nil {
		t.Fatal(err)
	}
	ct = make([]byte, len(padded))
	cipher.NewCBCEncrypter(b, iv).CryptBlocks(ct, padded)
	wrapped, err = rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, cek, nil)
	if err != nil {
		t.Fatal(err)
	}
	return wrapped, iv, ct
}

// assembleEnvelope rebuilds a CMS EnvelopedData from its parts. This is what a
// host does when it forges an IV or a ciphertext block around a genuine
// wrapped content key.
func assembleEnvelope(t *testing.T, wrapped, iv, ct []byte) []byte {
	t.Helper()
	aesAlg := tlv(0x30, cat(mustMarshal(t, oidAES256CBC), tlv(0x04, iv)))
	eci := tlv(0x30, cat(mustMarshal(t, oidData), aesAlg, tlv(0x80, ct)))
	keyAlg := tlv(0x30, mustMarshal(t, oidRSAOAEP))
	ver2 := tlv(0x02, []byte{2})
	ktri := tlv(0x30, cat(ver2, tlv(0x80, []byte{1, 2, 3, 4}), keyAlg, tlv(0x04, wrapped)))
	ed := tlv(0x30, cat(ver2, tlv(0x31, ktri), eci))
	return tlv(0x30, cat(mustMarshal(t, oidEnvelopedData), tlv(0xa0, ed)))
}

// recoverLastByte runs the classic CBC padding-oracle attack on the last byte
// of the final plaintext block, using only what a compromised host sees: the
// genuine envelope parts and the error text the provider returns. A guess is a
// "hit" when the response differs from the majority response, which is how an
// attacker who cannot see inside the enclave tells valid padding from invalid.
// It reports ok=false when no guess survives the confirmation query.
func recoverLastByte(t *testing.T, p *Provider, wrapped, iv, ct []byte) (got byte, ok bool) {
	t.Helper()
	nblocks := len(ct) / aes.BlockSize
	last := ct[(nblocks-1)*aes.BlockSize:]
	prev := iv
	if nblocks > 1 {
		prev = ct[(nblocks-2)*aes.BlockSize : (nblocks-1)*aes.BlockSize]
	}
	response := func(forgedIV []byte) string {
		_, err := p.DecryptCMSEnvelope(assembleEnvelope(t, wrapped, forgedIV, last))
		if err == nil {
			return ""
		}
		return err.Error()
	}

	forged := make([]byte, aes.BlockSize)
	var responses [256]string
	counts := map[string]int{}
	for g := range responses {
		forged[15] = byte(g)
		responses[g] = response(forged)
		counts[responses[g]]++
	}
	majority := ""
	for r, n := range counts {
		if n > counts[majority] {
			majority = r
		}
	}

	for g, r := range responses {
		if r == majority {
			continue
		}
		forged[15] = byte(g)
		// Rule out an accidental 0x02 0x02 style hit by disturbing byte 14.
		f2 := bytes.Clone(forged)
		f2[14] ^= 0xff
		if response(f2) == majority {
			continue
		}
		return byte(g) ^ 0x01 ^ prev[15], true // D[15] = g^1, P[15] = D[15]^prev[15]
	}
	return 0, false
}

// TestPaddingOracle_NoLongerRecoversPlaintext ports the original PoC. The
// control provider keeps one reusable key (the pre-fix behaviour) and the
// oracle recovers the secret's last byte. The real, single-use provider
// answers the very same attack with nothing.
func TestPaddingOracle_NoLongerRecoversPlaintext(t *testing.T) {
	t.Parallel()
	secret := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nSECRETSECRETSECRETSECRET\n-----END OPENSSH PRIVATE KEY-----\n")
	pad := aes.BlockSize - len(secret)%aes.BlockSize
	wantLast := byte(pad) // the last plaintext byte is the PKCS#7 pad length
	k0, k1 := newTestKey(t), newTestKey(t)

	t.Run("control: a reusable key leaks", func(t *testing.T) {
		t.Parallel()
		wrapped, iv, ct := kmsEmit(t, &k0.PublicKey, secret)
		got, ok := recoverLastByte(t, fixedKeyProvider(k0), wrapped, iv, ct)
		if !ok || got != wantLast {
			t.Fatalf("control attack failed (ok=%v got=%#x want=%#x): the regression test would prove nothing", ok, got, wantLast)
		}
	})

	t.Run("single-use key: the oracle is closed", func(t *testing.T) {
		t.Parallel()
		wrapped, iv, ct := kmsEmit(t, &k0.PublicKey, secret)
		p := &Provider{rsaKey: k0, newKey: keySequence(k1)}
		if got, ok := recoverLastByte(t, p, wrapped, iv, ct); ok {
			t.Fatalf("padding oracle recovered a plaintext byte (%#x) from a single-use key", got)
		}
	})
}
