package engine

import (
	"context"
	"errors"

	"github.com/qunerve/qunerve/internal/ports"
)

// AdmissionRequest describes an inbound call for an AdmissionGate to
// evaluate. Defined here, not imported from internal/core/control, so this
// package never depends on the control-plane mechanism built on top of
// it — compose.go bridges the two with a small adapter.
type AdmissionRequest struct {
	ServiceName string
	Method      string
	Metadata    map[string]string
}

// AdmissionGate makes the fleet-wide control-plane admission decision for
// an inbound call. It is consulted once, inside ServeSession.deliver — the
// one point both the broker-responder path and DispatchLocal already
// funnel through, regardless of which transport the call arrived over.
//
// Defined here, not in internal/ports, even though engine depends on it and
// doesn't implement it: its concrete implementation (compose.controlGateAdapter)
// bridges to internal/core/control, not to an internal/adapter driver — ports
// is reserved for the seam between a core package and a concrete adapter
// (see internal/ports's own package doc). Two independently-owned core packages stay
// decoupled through their own mirrored types instead (control.AdmissionRequest
// mirrors this one), bridged only at internal/compose.
type AdmissionGate interface {
	Allow(ctx context.Context, request AdmissionRequest) error
}

// ErrAdmissionDenied is the sentinel every AdmissionGate must return or wrap
// for a policy rejection. deliver checks for it specifically (errors.Is),
// not just "any non-nil error," so a denial stays distinguishable from an
// unrelated failure (a closed session, a handler panic) at every layer
// above it, all the way out to the application's own gRPC status.
var ErrAdmissionDenied = errors.New("admission denied")

// WithAdmissionGate installs the control-plane admission check. A nil gate
// (the default) means every inbound call is allowed — the engine itself
// stays policy-neutral either way.
func WithAdmissionGate(gate AdmissionGate) Option {
	return func(e *engineImpl) { e.gate = gate }
}

func deniedReply() *ports.BrokerMessage {
	return &ports.BrokerMessage{Metadata: map[string]string{metaDenied: "1"}}
}

func unavailableReply() *ports.BrokerMessage {
	return &ports.BrokerMessage{Metadata: map[string]string{metaUnavailable: "1"}}
}
