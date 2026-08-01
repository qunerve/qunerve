package engine

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/ports"
)

// fakeGate denies exactly the service names in deny, a trivial
// always-allow/always-deny test policy. Per AdmissionGate's own contract,
// the gate itself — not deliver — wraps ErrAdmissionDenied on rejection.
type fakeGate struct {
	deny map[string]bool
}

func (g fakeGate) Allow(_ context.Context, req AdmissionRequest) error {
	if g.deny[req.ServiceName] {
		return fmt.Errorf("%w: denied by policy", ErrAdmissionDenied)
	}
	return nil
}

func TestDispatchLocalDeniedByGateNeverReachesApplication(t *testing.T) {
	b := newFakeBroker()
	e := NewEngine(b, newFakeState(), WithAdmissionGate(fakeGate{deny: map[string]bool{"payment-service": true}}))
	ctx := context.Background()

	session, err := e.Register(ctx, "payment-service")
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	reached := make(chan struct{})
	go func() {
		for range session.Invocations() {
			close(reached)
		}
	}()

	_, _, err = e.DispatchLocal(ctx, "payment-service", "charge", nil, nil, nil)
	if !errors.Is(err, ErrAdmissionDenied) {
		t.Fatalf("DispatchLocal err = %v, want ErrAdmissionDenied", err)
	}
	if errors.Is(err, ports.ErrNoResponder) {
		t.Fatal("a denied call must not also look like no-responder")
	}
	select {
	case <-reached:
		t.Fatal("denied call reached the application handler")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestDispatchLocalAllowedByGatePassesThrough(t *testing.T) {
	b := newFakeBroker()
	e := NewEngine(b, newFakeState(), WithAdmissionGate(fakeGate{deny: map[string]bool{"payment-service": true}}))
	ctx := context.Background()

	session, err := e.Register(ctx, "checkout-service")
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	serveEcho(t, session)

	payload, _, err := e.DispatchLocal(ctx, "checkout-service", "process", []byte("hi"), nil, nil)
	if err != nil {
		t.Fatalf("DispatchLocal: %v", err)
	}
	if string(payload) != "echo:hi" {
		t.Errorf("payload = %q", payload)
	}
}

// TestInvokeDeniedByGatePropagatesThroughBrokerPath is the dispatch-parity
// counterpart to the DispatchLocal tests above: the broker-responder path
// never goes through DispatchLocal at all (Register wires it straight to
// ServeSession.dispatch), so this is what proves the admission gate,
// installed inside ServeSession.deliver, actually reaches that path too —
// not just the one DispatchLocal itself serves.
func TestInvokeDeniedByGatePropagatesThroughBrokerPath(t *testing.T) {
	b := newFakeBroker()
	e := NewEngine(b, newFakeState(), WithAdmissionGate(fakeGate{deny: map[string]bool{"payment-service": true}}))
	ctx := context.Background()

	session, err := e.Register(ctx, "payment-service")
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	reached := make(chan struct{})
	go func() {
		for range session.Invocations() {
			close(reached)
		}
	}()

	_, _, err = e.Invoke(ctx, "payment-service", "charge", []byte("hi"), nil)
	if !errors.Is(err, ErrAdmissionDenied) {
		t.Fatalf("Invoke err = %v, want ErrAdmissionDenied", err)
	}
	select {
	case <-reached:
		t.Fatal("denied call reached the application handler over the broker path")
	case <-time.After(50 * time.Millisecond):
	}
}

// errGateUnavailable is a stand-in for a gate's own dependency failing (a
// canceled context, a downstream error) — distinct from an actual policy
// rejection, and must not be reported as ErrAdmissionDenied.
var errGateUnavailable = errors.New("gate dependency unavailable")

type brokenGate struct{}

func (brokenGate) Allow(context.Context, AdmissionRequest) error { return errGateUnavailable }

// TestDispatchLocalNonDenialGateErrorIsNotReportedAsDenied guards against
// reintroducing the bug where deliver unconditionally wrapped every gate
// error as ErrAdmissionDenied: a gate failure unrelated to the actual
// policy decision must stay distinguishable from a real rejection.
func TestDispatchLocalNonDenialGateErrorIsNotReportedAsDenied(t *testing.T) {
	b := newFakeBroker()
	e := NewEngine(b, newFakeState(), WithAdmissionGate(brokenGate{}))
	ctx := context.Background()

	session, err := e.Register(ctx, "payment-service")
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	_, _, err = e.DispatchLocal(ctx, "payment-service", "charge", nil, nil, nil)
	if errors.Is(err, ErrAdmissionDenied) {
		t.Fatalf("DispatchLocal err = %v, want a non-denial error preserved as-is", err)
	}
	if !errors.Is(err, errGateUnavailable) {
		t.Fatalf("DispatchLocal err = %v, want it to wrap errGateUnavailable", err)
	}
}

func TestInvokeAllowedByGatePassesThrough(t *testing.T) {
	b := newFakeBroker()
	e := NewEngine(b, newFakeState(), WithAdmissionGate(fakeGate{deny: map[string]bool{"payment-service": true}}))
	ctx := context.Background()

	session, err := e.Register(ctx, "checkout-service")
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	serveEcho(t, session)

	payload, _, err := e.Invoke(ctx, "checkout-service", "process", []byte("hi"), nil)
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	if string(payload) != "echo:hi" {
		t.Errorf("payload = %q", payload)
	}
}
