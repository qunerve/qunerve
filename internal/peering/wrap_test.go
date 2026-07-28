package peering

import (
	"context"
	"errors"
	"testing"

	"github.com/qunerve/qunerve/internal/core/engine"
	"github.com/qunerve/qunerve/internal/ports"
)

// fakeRouter scripts one InvokeDirect outcome.
type fakeRouter struct {
	payload   []byte
	attempted bool
	err       error
	calls     int
}

func (f *fakeRouter) InvokeDirect(context.Context, string, string, []byte, map[string]string) ([]byte, map[string]string, bool, error) {
	f.calls++
	return f.payload, nil, f.attempted, f.err
}

// fakeInner records whether the broker path was taken.
type fakeInner struct {
	engine.Engine // panics if any unstubbed method is reached
	invokes       int
}

func (f *fakeInner) Invoke(context.Context, string, string, []byte, map[string]string) ([]byte, map[string]string, error) {
	f.invokes++
	return []byte("broker"), nil, nil
}

func TestWrapEngineFallsBackOnlyPreAttempt(t *testing.T) {
	router := &fakeRouter{attempted: false, err: errSessionBackoff}
	inner := &fakeInner{}
	e := WrapEngine(inner, router)

	payload, _, err := e.Invoke(context.Background(), "svc", "m", nil, nil)
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	if string(payload) != "broker" || inner.invokes != 1 {
		t.Fatalf("pre-attempt failure did not fall back to broker (payload=%q, broker invokes=%d)", payload, inner.invokes)
	}
}

func TestWrapEngineCommittedFailureNeverFallsBack(t *testing.T) {
	// The at-most-once contract: a failure after the attempt started must
	// reach the caller — resending through the broker could execute the
	// mutation twice.
	wireErr := errors.Join(ports.ErrBrokerUnavailable, errors.New("connection lost mid-call"))
	router := &fakeRouter{attempted: true, err: wireErr}
	inner := &fakeInner{}
	e := WrapEngine(inner, router)

	_, _, err := e.Invoke(context.Background(), "svc", "m", nil, nil)
	if !errors.Is(err, ports.ErrBrokerUnavailable) {
		t.Fatalf("err = %v, want the committed failure surfaced", err)
	}
	if inner.invokes != 0 {
		t.Fatal("committed direct failure was resent through the broker")
	}
}

func TestWrapEngineDirectSuccessSkipsBroker(t *testing.T) {
	router := &fakeRouter{attempted: true, payload: []byte("direct")}
	inner := &fakeInner{}
	e := WrapEngine(inner, router)

	payload, _, err := e.Invoke(context.Background(), "svc", "m", nil, nil)
	if err != nil || string(payload) != "direct" {
		t.Fatalf("payload=%q err=%v", payload, err)
	}
	if inner.invokes != 0 {
		t.Fatal("direct success still hit the broker")
	}
}
