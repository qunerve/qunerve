package ports

import (
	"context"
	"errors"
)

// ErrNoResponder signals an Invoke with no registered service instance.
var ErrNoResponder = errors.New("no responder registered for service")

// ErrBrokerUnavailable signals a broker that is unreachable or
// disconnected. Mapped to gRPC Unavailable. The gRPC adapter maps this
// (and ErrNoResponder) to canonical status codes, so the mapping from
// broker failure to API-facing status lives in one place instead of being
// re-derived per transport.
var ErrBrokerUnavailable = errors.New("broker unavailable")

// BrokerMessage represents the standardized event payload transported between sidecars.
type BrokerMessage struct {
	ID       string
	Topic    string
	Payload  []byte
	Metadata map[string]string
}

// Subscription represents an active subscription to a topic channel.
type Subscription interface {
	// Unsubscribe terminates the streaming listener.
	Unsubscribe() error
}

// ErrTooLarge classifies a rejection for size: a payload, its metadata, or
// an invocation reply beyond what the runtime permits. Callers branch on it
// to tell an oversized message — which cannot succeed on retry — from a
// transport failure, which may. It lives here rather than beside either
// producer because the engine and the size-checking decorator must classify
// the same condition identically.
var ErrTooLarge = errors.New("payload too large")

// BrokerConnector defines the lifecycle and messaging interfaces of the underlying broker backend.
type BrokerConnector interface {
	// Connect establishes physical connections to the remote cluster.
	Connect(ctx context.Context, connectionString string) error

	// Close gracefully disconnects from the broker.
	Close() error

	// Publish routes a raw payload to the distributed messaging system.
	Publish(ctx context.Context, topic string, msg *BrokerMessage) error

	// Subscribe listens asynchronously, streaming incoming payloads to a
	// callback handler. The connector acknowledges a message only when the
	// handler returns nil, so a handler failure (or a crash before it
	// returns) leaves the message unacknowledged and eligible for
	// redelivery — at-least-once delivery, not at-most-once.
	Subscribe(ctx context.Context, topic string, queueGroup string, handler func(*BrokerMessage) error) (Subscription, error)

	// Request executes a synchronous Request-Reply RPC pattern over the message broker network.
	Request(ctx context.Context, topic string, msg *BrokerMessage) (*BrokerMessage, error)

	// Respond registers a responder for incoming Request calls on the given
	// subject/queue group — this is what backs an application registering
	// itself as callable: the sidecar subscribes on the application's
	// behalf, and every Request that arrives is handed to handler.
	Respond(ctx context.Context, topic string, queueGroup string, handler func(*BrokerMessage) (*BrokerMessage, error)) (Subscription, error)
}
