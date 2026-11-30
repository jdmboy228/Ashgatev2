package vless

import (
	"fmt"
	"syscall"
	"testing"

	"ashgate/internal/logging"
)

// TestExplainHardFailureNoNetwork covers the classification that stops Check
// from retrying when the network itself is unreachable. It is a separate file
// because it needs isHardFailure from xray.go: local runs stub xray.go, so
// only CI compiles this test against the real function.
func TestExplainHardFailureNoNetwork(t *testing.T) {
	cause := fmt.Errorf("dial tcp 203.0.113.10:443: %w", syscall.ENETUNREACH)
	explained := Explain(cause)
	if explained.Error() != noNetwork {
		t.Fatalf("Explain(%v) = %q, want %q", cause, explained.Error(), noNetwork)
	}
	if !isHardFailure(explained) {
		t.Fatalf("Explain(%v) must be a hard failure", cause)
	}

	// The generic "server did not answer" explanation has no known cause, so
	// Check still retries it.
	if isHardFailure(logging.NewExplainedError(nil, notAnswered)) {
		t.Fatal("the generic not-answered explanation must not be a hard failure")
	}
}
