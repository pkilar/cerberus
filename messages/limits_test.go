package messages

import (
	"testing"
	"time"
)

// Both services enforce these limits, so loosening one must be a deliberate change.
func TestSigningLimits(t *testing.T) {
	t.Parallel()
	if MaxValidity != 24*time.Hour {
		t.Errorf("MaxValidity = %v, want 24h", MaxValidity)
	}
	if MaxPrincipals != 100 {
		t.Errorf("MaxPrincipals = %d, want 100", MaxPrincipals)
	}
}
