package peering

import (
	"errors"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/qunerve/qunerve/internal/core/engine"
)

// TestAdmissionDeniedSurvivesThePeerStatusRoundTrip pins the required
// mapping: an admission denial must be distinguishable from ErrNoResponder
// and from an ordinary failure on both sides of the peering wire, not
// folded into a generic status.
func TestAdmissionDeniedSurvivesThePeerStatusRoundTrip(t *testing.T) {
	original := engine.ErrAdmissionDenied
	wire := toPeerStatus(original)

	st, ok := status.FromError(wire)
	if !ok || st.Code() != codes.PermissionDenied {
		t.Fatalf("toPeerStatus(ErrAdmissionDenied) = %v, want codes.PermissionDenied", wire)
	}

	got := fromPeerStatus(wire)
	if !errors.Is(got, engine.ErrAdmissionDenied) {
		t.Fatalf("fromPeerStatus(%v) = %v, want an error wrapping engine.ErrAdmissionDenied", wire, got)
	}
}
