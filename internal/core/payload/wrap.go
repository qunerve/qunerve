package payload

import (
	"context"
	"fmt"

	"github.com/qunerve/qunerve/internal/core/engine"
	"github.com/qunerve/qunerve/internal/ports"
)

// Transport is what the size check needs from the broker: what a metadata
// map costs once serialized, which only the broker's own encoding knows,
// and whether the broker can still carry the resolved policy.
type Transport interface {
	MetadataOverhead(md map[string]string) int64
	BrokerIncompatible() bool
}

// WrapEngine enforces the payload policy on every operation that carries
// application data out of this runtime.
//
// It must be wrapped outermost, outside peering.WrapEngine: direct peer
// routing answers Invoke before delegating inward, so a check layered any
// further in is skipped whenever a peer route exists — the routing-dependent
// behavior a single limit exists to remove.
func WrapEngine(inner engine.Engine, policy Policy, tr Transport) engine.Engine {
	return &sizedEngine{Engine: inner, policy: policy, transport: tr}
}

type sizedEngine struct {
	engine.Engine
	policy    Policy
	transport Transport
}

func (e *sizedEngine) Invoke(ctx context.Context, serviceName, method string, payload []byte, metadata map[string]string) ([]byte, map[string]string, error) {
	metadata, err := e.check(serviceName, method, payload, metadata)
	if err != nil {
		return nil, nil, err
	}
	return e.Engine.Invoke(ctx, serviceName, method, payload, metadata)
}

func (e *sizedEngine) Publish(ctx context.Context, topic string, payload []byte, metadata map[string]string) (string, error) {
	// A topic is not an identifier the envelope allowance accounts for, so
	// it is passed empty rather than bounded here; the engine's own topic
	// grammar governs it.
	metadata, err := e.check("", "", payload, metadata)
	if err != nil {
		return "", err
	}
	return e.Engine.Publish(ctx, topic, payload, metadata)
}

func (e *sizedEngine) SetState(ctx context.Context, key string, value []byte, expectedVersion int64) (int64, error) {
	if _, err := e.check("", "", value, nil); err != nil {
		return 0, err
	}
	return e.Engine.SetState(ctx, key, value, expectedVersion)
}

// check validates one outbound operation and returns the metadata to send:
// unchanged when it is within budget, or with runtime-injected keys trimmed
// when trace context has outgrown its own allowance.
//
// Identifiers are bounded here rather than at their own validation because
// they are part of what the envelope allowance covers; an unbounded name
// would make the allowance unprovable.
func (e *sizedEngine) check(serviceName, method string, body []byte, metadata map[string]string) (map[string]string, error) {
	if e.transport.BrokerIncompatible() {
		return nil, ErrBrokerIncompatible
	}
	if int64(len(body)) > e.policy.MaxPayloadBytes {
		return nil, fmt.Errorf("%w: %d bytes exceeds the %d-byte limit",
			ports.ErrTooLarge, len(body), e.policy.MaxPayloadBytes)
	}
	if len(serviceName) > MaxIdentifierBytes {
		return nil, fmt.Errorf("%w: service name is %d bytes, limit is %d",
			ports.ErrTooLarge, len(serviceName), MaxIdentifierBytes)
	}
	if len(method) > MaxIdentifierBytes {
		return nil, fmt.Errorf("%w: method is %d bytes, limit is %d",
			ports.ErrTooLarge, len(method), MaxIdentifierBytes)
	}
	if len(metadata) == 0 {
		return metadata, nil
	}

	app, runtime := partition(metadata)
	if len(app) > MaxApplicationMetadataEntries {
		return nil, fmt.Errorf("%w: metadata has %d entries, limit is %d",
			ports.ErrTooLarge, len(app), MaxApplicationMetadataEntries)
	}
	if n := e.transport.MetadataOverhead(app); n > MaxApplicationMetadataBytes {
		return nil, fmt.Errorf("%w: metadata is %d bytes, limit is %d",
			ports.ErrTooLarge, n, MaxApplicationMetadataBytes)
	}
	if e.transport.MetadataOverhead(runtime) <= maxTrimmableRuntimeBytes {
		return metadata, nil
	}
	// Runtime-injected metadata is observability data the application did
	// not supply and cannot correct. Dropping trace context is a better
	// outcome than failing a call that is within every advertised limit.
	return e.trim(app, runtime), nil
}

// maxTrimmableRuntimeBytes is what the runtime's own metadata may occupy at
// the point this check runs — its budget less the caller assertion that is
// attached afterwards, whose bound is reserved rather than measured here.
const maxTrimmableRuntimeBytes = MaxRuntimeMetadataBytes - MaxCallerAssertionBytes

// trim sheds trace context until the runtime's metadata fits its budget,
// most expendable first, and returns the metadata to send. Trace baggage is
// unbounded by design and is the usual reason this runs.
//
// Only trace context is shed. The engine's wire-protocol keys carry the
// invocation's outcome, so dropping one would corrupt the exchange rather
// than degrade observability; they are bounded where they are written
// instead.
func (e *sizedEngine) trim(app, runtime map[string]string) map[string]string {
	for _, k := range droppableKeys {
		if e.transport.MetadataOverhead(runtime) <= maxTrimmableRuntimeBytes {
			break
		}
		delete(runtime, k)
	}
	out := make(map[string]string, len(app)+len(runtime))
	for k, v := range app {
		out[k] = v
	}
	for k, v := range runtime {
		out[k] = v
	}
	return out
}
