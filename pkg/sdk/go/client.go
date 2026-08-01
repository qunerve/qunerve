package qunerve

import (
	"context"
	"errors"
)

// Sentinel errors — the idiomatic translation of the sidecar's canonical
// gRPC status codes.
var (
	// ErrNotFound: GetState on a missing key.
	ErrNotFound = errors.New("qunerve: state key not found")
	// ErrConflict: SetState lost an optimistic-concurrency (CAS) race.
	ErrConflict = errors.New("qunerve: state version conflict")
	// ErrUnavailable: the broker is unreachable or no instance of the target
	// service is registered.
	ErrUnavailable = errors.New("qunerve: service unavailable")
	// ErrInvalidArgument: malformed topic, key, or service name.
	ErrInvalidArgument = errors.New("qunerve: invalid argument")
	// ErrTooLarge: a payload or its metadata exceeds the runtime's limit.
	// Retrying cannot succeed; the message names the actual and permitted
	// sizes, and Limits reports the bounds in advance.
	ErrTooLarge = errors.New("qunerve: payload too large")
)

// Limits are the runtime's bounds on what an application may send. They are
// resolved when the runtime connects to its broker and do not change while
// it runs, so a caller may read them once and cache the result.
type Limits struct {
	// MaxPayloadBytes is the largest payload accepted by Invoke, Publish,
	// SetState, and an invocation's reply, on every routing path.
	MaxPayloadBytes int64
	// MaxMetadataBytes and MaxMetadataEntries bound the metadata an
	// application supplies. Metadata the runtime adds, including trace
	// context, is budgeted separately and does not count against these.
	MaxMetadataBytes   int64
	MaxMetadataEntries int64
}

// HandlerError carries the remote handler's failure message from an Invoke.
type HandlerError struct {
	Message string
}

func (e *HandlerError) Error() string { return "qunerve: handler error: " + e.Message }

// Invocation is an incoming synchronous request dispatched to a Serve handler.
type Invocation struct {
	Method   string
	Payload  []byte
	Metadata map[string]string
	// Caller is the runtime's own statement of who issued this invocation.
	// It is read-only and cannot be produced by a caller writing metadata.
	Caller Caller
	// CallerInvocationID is the identifier the calling sidecar assigned to
	// this invocation. It is stable across every routing path, so it
	// correlates the two ends of one call — the value to log or store when
	// tracing a request back to its caller. Empty unless Caller.Verified,
	// because it arrives in metadata the caller controls and is only
	// trustworthy once that caller has been established.
	CallerInvocationID string
}

// Caller identifies who issued an invocation, as established by the runtime
// rather than claimed by the application that sent it.
//
// The two names differ in strength. NodeID is the calling sidecar, bound to
// the identity certificate that signed for this call. ServiceName is the
// calling application's own declaration, relayed and signed by that sidecar:
// several applications may share one sidecar, so within that sidecar an
// application can name a peer application. Treat NodeID as authoritative;
// treat ServiceName as authoritative only as far as the calling sidecar's
// local socket is trusted.
//
// Verified is false only where the deployment admits calls carrying no
// assertion, and both names are then empty. An invocation whose assertion was
// present but did not check out never reaches a handler.
type Caller struct {
	NodeID      string
	ServiceName string
	Verified    bool
}

// InvocationHandler answers one invocation. A non-nil error is propagated to
// the remote caller as a handler failure.
type InvocationHandler func(ctx context.Context, inv Invocation) ([]byte, error)

// Event is a delivered pub/sub message. Delivery is at-least-once — handlers
// must be idempotent.
type Event struct {
	ID       string
	Topic    string
	Payload  []byte
	Metadata map[string]string
}

// EventHandler processes one delivered event. Errors are returned to the
// Subscribe caller for observability only: there is no application-level
// ack, so an error does not trigger redelivery.
type EventHandler func(ctx context.Context, ev Event) error

// State is a versioned value from the distributed state store.
type State struct {
	Value   []byte
	Version int64
}

// Client is the mode-agnostic Qunerve runtime interface. Implementations:
// gRPC over UDS (package sidecar) and in-process (package embedded).
type Client interface {
	// Invoke synchronously calls a method on a registered service.
	Invoke(ctx context.Context, service, method string, payload []byte, metadata map[string]string) ([]byte, map[string]string, error)

	// Serve registers this application as service and dispatches incoming
	// invocations to handler until ctx is cancelled or the runtime fails.
	Serve(ctx context.Context, service string, handler InvocationHandler) error

	// Publish writes an event to the durable stream, returning its message ID.
	Publish(ctx context.Context, topic string, payload []byte, metadata map[string]string) (string, error)

	// Subscribe streams events for topic to handler until ctx is cancelled.
	// A non-empty consumerGroup load-balances across group members.
	Subscribe(ctx context.Context, topic, consumerGroup string, handler EventHandler) error

	// GetState returns the value and version for key, or ErrNotFound.
	GetState(ctx context.Context, key string) (State, error)

	// SetState writes key. expectedVersion enforces the optimistic lock
	// (ErrConflict on a stale version); 0 skips the check. Returns the new
	// version for chained CAS updates.
	SetState(ctx context.Context, key string, value []byte, expectedVersion int64) (int64, error)

	// DeleteState removes key; deleting a missing key succeeds.
	DeleteState(ctx context.Context, key string) error

	// Limits reports the runtime's bounds on what this client may send.
	// The values are fixed for the runtime's lifetime, so a caller may read
	// them once and reuse the result.
	Limits(ctx context.Context) (Limits, error)

	// Close releases the connection to the runtime.
	Close() error
}
