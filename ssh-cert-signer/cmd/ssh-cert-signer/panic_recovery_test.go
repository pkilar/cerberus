package main

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"testing"

	"github.com/pkilar/cerberus/messages"

	"golang.org/x/crypto/ssh"
)

// panickingSigner has a usable public key but panics when asked to sign.
type panickingSigner struct{ ssh.Signer }

func (panickingSigner) Sign(io.Reader, []byte) (*ssh.Signature, error) {
	panic("signer exploded")
}

// A panic while handling one request must not take the enclave process, and the
// loaded CA key with it, down. The host gets a generic error and the next request is served.
func TestHandleConnection_HandlerPanicIsContained(t *testing.T) {
	resetCASigner(t)
	var signer ssh.Signer = panickingSigner{createTestSigner(t)}
	caSigner.Store(&signer)

	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	go handleConnection(t.Context(), server)

	replies := bufio.NewReader(client)
	roundTrip := func(req messages.Request) messages.Response {
		t.Helper()
		body, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if _, err := client.Write(append(body, '\n')); err != nil {
			t.Fatalf("write: %v", err)
		}
		line, err := replies.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		var resp messages.Response
		if err := json.Unmarshal(line, &resp); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		return resp
	}

	resp := roundTrip(messages.Request{SignSshKey: &messages.EnclaveSigningRequest{
		SSHKey:     createTestPublicKey(t),
		KeyID:      "panic",
		Principals: []string{"alice"},
		Validity:   "1h",
	}})
	if resp.Error == nil || *resp.Error != "internal error" {
		t.Fatalf("want the generic internal error, got %+v", resp)
	}
	if resp.SignSshKey != nil {
		t.Fatal("a panicked request must not return a certificate")
	}

	next := roundTrip(messages.Request{Ping: &messages.PingRequest{}})
	if next.Pong == nil || !next.Pong.SignerLoaded {
		t.Fatalf("want the next request to be served, got %+v", next)
	}
}
