package embedded

import (
	"context"
	"errors"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	oteltrace "go.opentelemetry.io/otel/trace"

	"github.com/qunerve/qunerve/internal/compose/runtime"
	"github.com/qunerve/qunerve/internal/core/engine"
	payloadpkg "github.com/qunerve/qunerve/internal/core/payload"
	"github.com/qunerve/qunerve/internal/infra/tracing"
	"github.com/qunerve/qunerve/internal/ports"
	qunerve "github.com/qunerve/qunerve/pkg/sdk/go"
)

// defaultInvokeTimeout bounds Invoke when the caller sets no deadline —
// the same guard the gRPC adapter applies in sidecar mode.
const defaultInvokeTimeout = 30 * time.Second

// client drives the engine directly: the embedded-mode counterpart of the
// sidecar's gRPC adapter. Every method mirrors that adapter's semantics —
// spans, metadata trace propagation, ack policy — so the two modes stay
// behaviorally identical; the dual-mode suite in test/clienttest is the
// enforcement.
type client struct {
	rt *runtime.Runtime

	// callerService is this application's own declared name, sent inward on
	// every invocation for the runtime to sign into its caller assertion.
	// Embedded mode calls the engine directly rather than through the
	// app-facing protocol, so the declaration is carried here instead of on
	// an InvokeRequest.
	callerService string

	closeOnce sync.Once
	closeErr  error
}

var _ qunerve.Client = (*client)(nil)

// Limits reports the runtime's payload bounds. Embedded mode reads them
// from the composed runtime directly rather than over a status call, and
// crosses no transport, so the same policy governs both modes without a
// second path to keep in step.
func (c *client) Limits(context.Context) (qunerve.Limits, error) {
	p := c.rt.PayloadLimits()
	return qunerve.Limits{
		MaxPayloadBytes:    p.MaxPayloadBytes,
		MaxMetadataBytes:   payloadpkg.MaxApplicationMetadataBytes,
		MaxMetadataEntries: payloadpkg.MaxApplicationMetadataEntries,
	}, nil
}

// Close flushes pending spans and releases the broker connection.
func (c *client) Close() error {
	c.closeOnce.Do(func() { c.closeErr = c.rt.Close() })
	return c.closeErr
}

// --- Synchronous RPC: caller side ---

func (c *client) Invoke(ctx context.Context, service, method string, payload []byte, metadata map[string]string) ([]byte, map[string]string, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultInvokeTimeout)
		defer cancel()
	}

	// The application's context already carries any active span — no gRPC
	// boundary to extract from. Span the broker hop and inject trace context
	// into outbound message metadata.
	ctx, span := c.rt.Tracing.Start(ctx, "qunerve.invoke "+service, oteltrace.SpanKindClient,
		attribute.String("qunerve.service", service),
		attribute.String("qunerve.method", method),
	)
	meta := c.rt.Tracing.InjectMap(ctx, metadata)
	meta = engine.DeclareCaller(meta, c.callerService)

	payload, replyMeta, err := c.rt.Engine.Invoke(ctx, service, method, payload, meta)
	tracing.End(span, err)
	if err != nil {
		return nil, nil, mapErr(err)
	}
	return payload, replyMeta, nil
}

// --- Synchronous RPC: callee side ---

func (c *client) Serve(ctx context.Context, service string, handler qunerve.InvocationHandler) error {
	session, err := c.rt.Engine.Register(ctx, service)
	if err != nil {
		return mapErr(err)
	}

	// Handlers run concurrently, exactly like the sidecar-mode client.
	// Cancelling ctx is the normal way to stop serving: the session closes,
	// in-flight invocations fail back to their callers as unavailable, and
	// we wait for handlers before returning.
	var inFlight sync.WaitGroup
	for {
		select {
		case <-ctx.Done():
			session.Close() //nolint:errcheck // idempotent teardown
			inFlight.Wait()
			return nil
		case inv, ok := <-session.Invocations():
			if !ok {
				inFlight.Wait()
				return nil
			}
			inFlight.Add(1)
			go func() {
				defer inFlight.Done()
				c.dispatch(ctx, session, inv, handler)
			}()
		}
	}
}

// dispatch answers one invocation: extract the caller's trace context from
// message metadata, open the server-side span (the one the gRPC adapter
// opens in sidecar mode), run the handler, and complete the invocation.
// Unlike sidecar mode, the handler receives the span's context directly.
func (c *client) dispatch(ctx context.Context, session *engine.ServeSession, inv engine.Invocation, handler qunerve.InvocationHandler) {
	invCtx := c.rt.Tracing.ExtractMap(ctx, inv.Metadata)
	invCtx, span := c.rt.Tracing.Start(invCtx, "qunerve.serve "+inv.ServiceName, oteltrace.SpanKindServer,
		attribute.String("qunerve.service", inv.ServiceName),
		attribute.String("qunerve.method", inv.Method),
	)

	body, err := handler(invCtx, qunerve.Invocation{
		Method:   inv.Method,
		Payload:  inv.Payload,
		Metadata: inv.Metadata,
		Caller: qunerve.Caller{
			NodeID:      inv.Caller.NodeID,
			ServiceName: inv.Caller.ServiceName,
			Verified:    inv.Caller.Verified,
		},
		CallerInvocationID: inv.CallerInvocationID,
	})
	tracing.End(span, err)

	reply := engine.InvocationReply{Payload: body}
	if err != nil {
		// Bounded for the same reason the sidecar adapter bounds it: the
		// error travels in the reply envelope and would otherwise be the one
		// unbounded field in it.
		reply.Err = payloadpkg.Truncate(err.Error(), payloadpkg.MaxRuntimeMetadataBytes)
		reply.Payload = nil
	}
	if cerr := session.Complete(inv.ID, reply); cerr != nil {
		if !errors.Is(cerr, ports.ErrTooLarge) {
			// The only other failure is an unknown invocation ID, which here
			// means the session closed underneath us — the engine has already
			// failed the invocation back to its caller as unavailable.
			return
		}
		// An oversized reply must still answer the caller: replacing it with
		// the failure is what keeps the caller from waiting out its deadline
		// for a result the runtime will never deliver.
		session.Complete(inv.ID, engine.InvocationReply{ //nolint:errcheck
			Err: payloadpkg.Truncate(cerr.Error(), payloadpkg.MaxRuntimeMetadataBytes),
		})
	}
}

// --- Pub/Sub ---

func (c *client) Publish(ctx context.Context, topic string, payload []byte, metadata map[string]string) (string, error) {
	ctx, span := c.rt.Tracing.Start(ctx, "qunerve.publish "+topic, oteltrace.SpanKindProducer,
		attribute.String("qunerve.topic", topic),
	)
	meta := c.rt.Tracing.InjectMap(ctx, metadata)

	id, err := c.rt.Engine.Publish(ctx, topic, payload, meta)
	tracing.End(span, err)
	if err != nil {
		return "", mapErr(err)
	}
	return id, nil
}

func (c *client) Subscribe(ctx context.Context, topic, consumerGroup string, handler qunerve.EventHandler) error {
	sub, err := c.rt.Engine.Subscribe(ctx, topic, consumerGroup, func(ev engine.Event) error {
		// A cancelled subscriber can no longer take delivery: leave the
		// event unacknowledged for redelivery — the embedded equivalent of
		// a failed stream write in sidecar mode.
		if ctx.Err() != nil {
			return ctx.Err()
		}
		evCtx := c.rt.Tracing.ExtractMap(ctx, ev.Metadata)
		evCtx, span := c.rt.Tracing.Start(evCtx, "qunerve.deliver "+ev.Topic, oteltrace.SpanKindConsumer,
			attribute.String("qunerve.topic", ev.Topic),
		)
		// Handler errors are observability-only — delivery to the
		// application acknowledges the event, matching sidecar mode where the
		// sidecar acks on a successful stream write.
		_ = handler(evCtx, qunerve.Event{
			ID:       ev.ID,
			Topic:    ev.Topic,
			Payload:  ev.Payload,
			Metadata: ev.Metadata,
		})
		tracing.End(span, nil)
		return nil
	})
	if err != nil {
		return mapErr(err)
	}
	defer sub.Unsubscribe() //nolint:errcheck // subscription teardown

	<-ctx.Done()
	return nil
}

// --- State ---

func (c *client) GetState(ctx context.Context, key string) (qunerve.State, error) {
	value, version, err := c.rt.Engine.GetState(ctx, key)
	if err != nil {
		return qunerve.State{}, mapErr(err)
	}
	return qunerve.State{Value: value, Version: version}, nil
}

func (c *client) SetState(ctx context.Context, key string, value []byte, expectedVersion int64) (int64, error) {
	version, err := c.rt.Engine.SetState(ctx, key, value, expectedVersion)
	if err != nil {
		return 0, mapErr(err)
	}
	return version, nil
}

func (c *client) DeleteState(ctx context.Context, key string) error {
	if err := c.rt.Engine.DeleteState(ctx, key); err != nil {
		return mapErr(err)
	}
	return nil
}
