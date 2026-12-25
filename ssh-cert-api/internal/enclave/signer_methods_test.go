package enclave

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pkilar/cerberus/messages"
)

// fakeEnclave serves exactly one request on a Unix socket and points the client
// at it through SignerEndpointEnv. It answers with reply and hands the request
// line it received to the returned channel. The channel is closed without a
// value when no request arrives.
func fakeEnclave(t *testing.T, reply string) <-chan []byte {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "signer.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	t.Setenv(SignerEndpointEnv, "unix://"+sock)

	got := make(chan []byte, 1)
	go func() {
		defer close(got)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		line, err := bufio.NewReader(conn).ReadBytes('\n')
		if err != nil {
			return
		}
		got <- line
		_, _ = conn.Write([]byte(reply + "\n"))
	}()
	return got
}

// requestVariants returns the top-level keys of the request line the fake
// enclave received.
func requestVariants(t *testing.T, got <-chan []byte) (keys []string, body map[string]json.RawMessage) {
	t.Helper()
	line, ok := <-got
	if !ok {
		t.Fatal("the fake enclave received no request")
	}
	if err := json.Unmarshal(line, &body); err != nil {
		t.Fatalf("request is not a JSON object: %v", err)
	}
	for k := range body {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys, body
}

// signerMethods lists every enclave call with a reply that succeeds, the one
// request variant it must send, and the error it must return when the reply
// lacks the payload it asked for.
var signerMethods = []struct {
	name       string
	variant    string // the only top-level key the request may carry
	okReply    string
	missingErr string
	call       func(ctx context.Context) (payload any, err error)
}{
	{
		name:       "Ping",
		variant:    "ping",
		okReply:    `{"pong":{"signerLoaded":true}}`,
		missingErr: "no pong in response",
		call: func(ctx context.Context) (any, error) {
			r, err := New().Ping(ctx)
			if r == nil {
				return nil, err
			}
			return r, err
		},
	},
	{
		name:       "GetEnclaveMetrics",
		variant:    "getEnclaveMetrics",
		okReply:    `{"enclaveMetrics":{"cpu":{"user":1},"memory":{"totalBytes":2}}}`,
		missingErr: "no enclaveMetrics in response",
		call: func(ctx context.Context) (any, error) {
			r, err := New().GetEnclaveMetrics(ctx)
			if r == nil {
				return nil, err
			}
			return r, err
		},
	},
	{
		name:       "SignPublicKey",
		variant:    "signSshKey",
		okReply:    `{"signSshKey":{"signed_key":"ecdsa-sha2-nistp384-cert-v01@openssh.com AAAA"}}`,
		missingErr: "no signed key in response",
		call: func(ctx context.Context) (any, error) {
			s, err := New().SignPublicKey(ctx, &messages.EnclaveSigningRequest{
				SSHKey: "k", KeyID: "alice@EXAMPLE.COM", Principals: []string{"deploy"}, Validity: "1h",
			})
			if s == "" {
				return nil, err
			}
			return s, err
		},
	},
	{
		name:       "BeginKeyLoad",
		variant:    "beginKeyLoad",
		okReply:    `{"beginKeyLoad":{"loaded":true}}`,
		missingErr: "no beginKeyLoad in response",
		call: func(ctx context.Context) (any, error) {
			r, err := New().BeginKeyLoad(ctx, &messages.BeginKeyLoadRequest{})
			if r == nil {
				return nil, err
			}
			return r, err
		},
	},
	{
		name:       "CompleteKeyLoad",
		variant:    "completeKeyLoad",
		okReply:    `{"completeKeyLoad":{"success":true}}`,
		missingErr: "no completeKeyLoad in response",
		call: func(ctx context.Context) (any, error) {
			r, err := New().CompleteKeyLoad(ctx, &messages.CompleteKeyLoadRequest{CiphertextForRecipient: []byte{1}})
			if r == nil {
				return nil, err
			}
			return r, err
		},
	},
}

// Each call sends exactly one request variant: the enclave refuses a request
// that sets more than one, and a call that set the wrong one would be answered
// as a different command.
func TestSignerMethods_SendOneVariantAndReturnThePayload(t *testing.T) {
	for _, m := range signerMethods {
		t.Run(m.name, func(t *testing.T) {
			got := fakeEnclave(t, m.okReply)
			payload, err := m.call(t.Context())
			if err != nil {
				t.Fatalf("%s: %v", m.name, err)
			}
			if payload == nil {
				t.Fatalf("%s returned no payload for %s", m.name, m.okReply)
			}
			keys, _ := requestVariants(t, got)
			if !slices.Equal(keys, []string{m.variant}) {
				t.Fatalf("request variants = %v, want only %q", keys, m.variant)
			}
		})
	}
}

// An enclave error is the answer, whatever else the reply carries. A reply
// with both an error and a payload must never be treated as a success: for
// SignPublicKey that would hand a refused request's certificate to the caller,
// and for Ping it would report a failing enclave as healthy.
func TestSignerMethods_EnclaveErrorWinsOverPayload(t *testing.T) {
	for _, m := range signerMethods {
		t.Run(m.name, func(t *testing.T) {
			// The successful reply with an error added: nothing else differs
			// from the reply the previous test accepts.
			reply := `{"error":"refused by test",` + strings.TrimPrefix(m.okReply, "{")
			fakeEnclave(t, reply)
			payload, err := m.call(t.Context())
			if err == nil || !strings.Contains(err.Error(), "enclave error: refused by test") {
				t.Fatalf("%s err = %v, want the enclave's error", m.name, err)
			}
			if payload != nil {
				t.Fatalf("%s returned a payload (%v) together with an enclave error", m.name, payload)
			}
		})
	}
}

// A reply that parses but answers a different command, or none, is refused
// with the method's own error and yields no payload.
func TestSignerMethods_RefuseReplyWithoutTheirPayload(t *testing.T) {
	for _, m := range signerMethods {
		// Every other method's successful reply, plus the empty object.
		replies := []string{`{}`}
		for _, other := range signerMethods {
			if other.name != m.name {
				replies = append(replies, other.okReply)
			}
		}
		for _, reply := range replies {
			t.Run(m.name+"/"+reply, func(t *testing.T) {
				fakeEnclave(t, reply)
				payload, err := m.call(t.Context())
				if err == nil || !strings.Contains(err.Error(), m.missingErr) {
					t.Fatalf("%s err = %v, want %q", m.name, err, m.missingErr)
				}
				if payload != nil {
					t.Fatalf("%s returned a payload (%v) for a reply that has none", m.name, payload)
				}
			})
		}
	}
}

// A signing reply whose key is empty is not a certificate.
func TestSignPublicKey_RefusesEmptySignedKey(t *testing.T) {
	for _, reply := range []string{`{"signSshKey":{}}`, `{"signSshKey":{"signed_key":""}}`} {
		t.Run(reply, func(t *testing.T) {
			fakeEnclave(t, reply)
			signed, err := New().SignPublicKey(t.Context(), &messages.EnclaveSigningRequest{
				SSHKey: "k", KeyID: "alice@EXAMPLE.COM", Principals: []string{"deploy"}, Validity: "1h",
			})
			if err == nil || !strings.Contains(err.Error(), "no signed key in response") {
				t.Fatalf("err = %v, want the missing-key refusal", err)
			}
			if signed != "" {
				t.Fatalf("signed = %q, want empty", signed)
			}
		})
	}
}

// The signing request reaches the enclave field for field: the principals,
// validity, options and extensions on the wire are the ones the caller passed,
// which the /sign handler built from the authorization result.
func TestSignPublicKey_SendsTheRequestUnchanged(t *testing.T) {
	want := messages.EnclaveSigningRequest{
		SSHKey:           "ecdsa-sha2-nistp384 AAAA",
		KeyID:            "alice@EXAMPLE.COM",
		Principals:       []string{"deploy", "web"},
		Validity:         "8h",
		Permissions:      map[string]string{"permit-pty": ""},
		CustomAttributes: map[string]string{"team@example.com": "infra"},
		CriticalOptions:  map[string]string{"source-address": "192.0.2.0/24"},
	}
	got := fakeEnclave(t, `{"signSshKey":{"signed_key":"cert"}}`)
	if _, err := New().SignPublicKey(t.Context(), &want); err != nil {
		t.Fatalf("SignPublicKey: %v", err)
	}
	_, body := requestVariants(t, got)

	dec := json.NewDecoder(strings.NewReader(string(body["signSshKey"])))
	dec.DisallowUnknownFields()
	var sent messages.EnclaveSigningRequest
	if err := dec.Decode(&sent); err != nil {
		t.Fatalf("decode sent request: %v", err)
	}
	wantJSON, _ := json.Marshal(want)
	sentJSON, _ := json.Marshal(sent)
	if string(sentJSON) != string(wantJSON) {
		t.Fatalf("request on the wire differs from the one passed in\n sent: %s\n want: %s", sentJSON, wantJSON)
	}
}

// No listener: the dial error is reported as a connection failure, not as an
// enclave reply.
func TestSignerMethods_DialFailureIsReported(t *testing.T) {
	t.Setenv(SignerEndpointEnv, "unix://"+filepath.Join(t.TempDir(), "absent.sock"))
	for _, m := range signerMethods {
		t.Run(m.name, func(t *testing.T) {
			payload, err := m.call(t.Context())
			if err == nil || !strings.Contains(err.Error(), "failed to connect to enclave") {
				t.Fatalf("%s err = %v, want a connection failure", m.name, err)
			}
			if payload != nil {
				t.Fatalf("%s returned a payload (%v) without a connection", m.name, payload)
			}
		})
	}
}
