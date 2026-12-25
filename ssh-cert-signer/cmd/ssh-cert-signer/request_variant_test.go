package main

import (
	"testing"
)

// A request that names no operation is refused, not answered as some default one.
func TestProcessRequest_RefusesRequestWithNoVariant(t *testing.T) {
	if resp := processRequest(t.Context(), []byte(`{"ping":{}}`)); resp.Pong == nil || resp.Error != nil {
		t.Fatalf("a ping request should be answered with a pong, got %+v", resp)
	}

	resp := processRequest(t.Context(), []byte(`{}`))
	if resp.Pong != nil {
		t.Fatalf("an empty request was answered as a ping: %+v", resp)
	}
	if resp.Error == nil || *resp.Error != errUnexpectedCommand.Error() {
		t.Fatalf("want %q, got %+v", errUnexpectedCommand, resp)
	}
}
