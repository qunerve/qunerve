package grpcadapter

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	oteltrace "go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	runtimev1 "github.com/qunerve/qunerve/api/runtime/v1"
	"github.com/qunerve/qunerve/internal/core/engine"
	"github.com/qunerve/qunerve/internal/core/payload"
	"github.com/qunerve/qunerve/internal/infra/tracing"
	"github.com/qunerve/qunerve/internal/ports"
)

// defaultInvokeTimeout bounds Invoke when the caller sets no gRPC deadline,
// so a missing responder reply cannot block a broker goroutine forever.
const defaultInvokeTimeout = 30 * time.Second

// StatusSource reports facts about the assembled runtime that the read-only
// Status RPC answers with: its broker-connectivity health, and the payload
// limits it resolved when it connected. Both are properties of the
// composition rather than of business behavior, which is why they are kept
// off engine.Engine — the engine stays broker-agnostic.
//
// Optional; a nil source reports healthy and omits limits, since a runtime
// with no status source has no known way to be unhealthy and no resolved
// policy to report.
type StatusSource interface {
	BrokerConnected() bool
	PayloadLimits() payload.Policy
}

// GrpcAdapter implements runtimev1.QunerveRuntimeServer by delegating to the engine.
type GrpcAdapter struct {
	runtimev1.UnimplementedQunerveRuntimeServer
	engine     engine.Engine
	trace      *tracing.Tracing
	status     StatusSource
	instanceID string
}

// NewGrpcAdapter builds the adapter. tr may be tracing.Disabled(); status
// may be nil (Status then always reports healthy). instanceID is echoed
// back verbatim by the Status RPC — empty when the caller has no launch
// identity to report.
func NewGrpcAdapter(e engine.Engine, tr *tracing.Tracing, status StatusSource, instanceID string) *GrpcAdapter {
	if tr == nil {
		tr = tracing.Disabled()
	}
	return &GrpcAdapter{engine: e, trace: tr, status: status, instanceID: instanceID}
}

// --- Synchronous RPC ---

func (a *GrpcAdapter) Invoke(ctx context.Context, req *runtimev1.InvokeRequest) (*runtimev1.InvokeResponse, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultInvokeTimeout)
		defer cancel()
	}

	// Interceptor chain: extract trace context from the gRPC boundary, span
	// the broker hop, and inject it into outbound message metadata.
	ctx = a.trace.ExtractGRPC(ctx)
	ctx, span := a.trace.Start(ctx, "qunerve.invoke "+req.ServiceName, oteltrace.SpanKindClient,
		attribute.String("qunerve.service", req.ServiceName),
		attribute.String("qunerve.method", req.Method),
	)
	meta := a.trace.InjectMap(ctx, req.Metadata)
	// The caller's declared service name is handed inward as reserved
	// metadata, which the signing decorator folds into its assertion and
	// removes. It is written unconditionally, so an application that names
	// the reserved key itself cannot influence what is asserted; a client
	// that declared nothing asserts nothing.
	meta = engine.DeclareCaller(meta, req.CallerService)

	body, replyMeta, err := a.engine.Invoke(ctx, req.ServiceName, req.Method, req.Payload, meta)
	tracing.End(span, err)
	if err != nil {
		return nil, toStatus(err)
	}
	return &runtimev1.InvokeResponse{Payload: body, Metadata: replyMeta}, nil
}

// Serve implements the callee side of synchronous RPC: the first
// client message must be a Registration; every subsequent message is an
// InvocationResult. Closing the stream deregisters the service and fails
// in-flight invocations back to their callers.
func (a *GrpcAdapter) Serve(stream runtimev1.QunerveRuntime_ServeServer) error {
	first, err := stream.Recv()
	if err != nil {
		return toStatus(fmt.Errorf("%w: registration never arrived", engine.ErrInvalidArgument))
	}
	reg := first.GetRegistration()
	if reg == nil {
		return toStatus(fmt.Errorf("%w: first Serve message must be a Registration", engine.ErrInvalidArgument))
	}

	session, err := a.engine.Register(stream.Context(), reg.ServiceName)
	if err != nil {
		return toStatus(err)
	}
	defer session.Close() //nolint:errcheck // idempotent; unsubscribes on any exit path

	// Server-side spans live from invocation dispatch until the app's result.
	var spanMu sync.Mutex
	openSpans := map[string]oteltrace.Span{}
	endSpan := func(id string, err error) {
		spanMu.Lock()
		span, ok := openSpans[id]
		delete(openSpans, id)
		spanMu.Unlock()
		if ok {
			tracing.End(span, err)
		}
	}
	defer func() {
		spanMu.Lock()
		for id, span := range openSpans {
			delete(openSpans, id)
			tracing.End(span, errors.New("serve stream closed"))
		}
		spanMu.Unlock()
	}()

	// Forward incoming invocations to the application.
	sendErr := make(chan error, 1)
	go func() {
		for inv := range session.Invocations() {
			invCtx := a.trace.ExtractMap(stream.Context(), inv.Metadata)
			_, span := a.trace.Start(invCtx, "qunerve.serve "+inv.ServiceName, oteltrace.SpanKindServer,
				attribute.String("qunerve.service", inv.ServiceName),
				attribute.String("qunerve.method", inv.Method),
			)
			spanMu.Lock()
			openSpans[inv.ID] = span
			spanMu.Unlock()

			err := stream.Send(&runtimev1.ServeToApp{
				InvocationId: inv.ID,
				Request: &runtimev1.InvokeRequest{
					ServiceName: inv.ServiceName,
					Method:      inv.Method,
					Payload:     inv.Payload,
					Metadata:    inv.Metadata,
				},
				Caller: &runtimev1.CallerIdentity{
					NodeId:      inv.Caller.NodeID,
					ServiceName: inv.Caller.ServiceName,
					Verified:    inv.Caller.Verified,
				},
				CallerInvocationId: inv.CallerInvocationID,
			})
			if err != nil {
				sendErr <- err
				return
			}
		}
		sendErr <- nil
	}()

	// Pump results from the application back to the engine.
	for {
		msg, err := stream.Recv()
		if err != nil {
			// App closed the stream or crashed: deregister; in-flight
			// invocations fail back as Unavailable.
			session.Close() //nolint:errcheck
			<-sendErr
			return nil
		}
		res := msg.GetResult()
		if res == nil {
			session.Close() //nolint:errcheck
			<-sendErr
			return toStatus(fmt.Errorf("%w: expected InvocationResult after registration", engine.ErrInvalidArgument))
		}
		var handlerErr error
		if res.Error != "" {
			handlerErr = errors.New(res.Error)
		}
		endSpan(res.InvocationId, handlerErr)

		// The error string travels back to the caller inside the reply
		// envelope, where it competes with the payload for the broker's
		// maximum. It is bounded here, on arrival, rather than deeper in:
		// past this point it has already crossed this socket. Truncating
		// beats rejecting — a reply lost because its error message was long
		// would replace a useful failure with an unhelpful one.
		if err := session.Complete(res.InvocationId, engine.InvocationReply{
			Payload:  res.Payload,
			Metadata: res.Metadata,
			Err:      payload.Truncate(res.Error, payload.MaxRuntimeMetadataBytes),
		}); err != nil {
			session.Close() //nolint:errcheck
			<-sendErr
			return toStatus(err)
		}
	}
}

// --- Pub/Sub ---

func (a *GrpcAdapter) Publish(ctx context.Context, req *runtimev1.PublishRequest) (*runtimev1.PublishResponse, error) {
	ctx = a.trace.ExtractGRPC(ctx)
	ctx, span := a.trace.Start(ctx, "qunerve.publish "+req.Topic, oteltrace.SpanKindProducer,
		attribute.String("qunerve.topic", req.Topic),
	)
	meta := a.trace.InjectMap(ctx, req.Metadata)

	id, err := a.engine.Publish(ctx, req.Topic, req.Payload, meta)
	tracing.End(span, err)
	if err != nil {
		return nil, toStatus(err)
	}
	return &runtimev1.PublishResponse{MessageId: id}, nil
}

func (a *GrpcAdapter) Subscribe(req *runtimev1.SubscribeRequest, stream runtimev1.QunerveRuntime_SubscribeServer) error {
	ctx := stream.Context()

	// gRPC server streams are not safe for concurrent Send.
	var mu sync.Mutex
	sub, err := a.engine.Subscribe(ctx, req.Topic, req.ConsumerGroup, func(ev engine.Event) error {
		evCtx := a.trace.ExtractMap(ctx, ev.Metadata)
		_, span := a.trace.Start(evCtx, "qunerve.deliver "+ev.Topic, oteltrace.SpanKindConsumer,
			attribute.String("qunerve.topic", ev.Topic),
		)

		mu.Lock()
		defer mu.Unlock()
		// A failed write leaves the event unacknowledged for redelivery
		// (at-least-once).
		err := stream.Send(&runtimev1.EventEnvelope{
			MessageId: ev.ID,
			Topic:     ev.Topic,
			Payload:   ev.Payload,
			Metadata:  ev.Metadata,
		})
		tracing.End(span, err)
		return err
	})
	if err != nil {
		return toStatus(err)
	}
	defer sub.Unsubscribe() //nolint:errcheck // stream teardown

	<-ctx.Done()
	return nil
}

// --- State ---

func (a *GrpcAdapter) GetState(ctx context.Context, req *runtimev1.GetStateRequest) (*runtimev1.GetStateResponse, error) {
	value, version, err := a.engine.GetState(ctx, req.Key)
	if err != nil {
		return nil, toStatus(err)
	}
	return &runtimev1.GetStateResponse{Value: value, Version: version}, nil
}

func (a *GrpcAdapter) SetState(ctx context.Context, req *runtimev1.SetStateRequest) (*runtimev1.SetStateResponse, error) {
	version, err := a.engine.SetState(ctx, req.Key, req.Value, req.ExpectedVersion)
	if err != nil {
		return nil, toStatus(err)
	}
	return &runtimev1.SetStateResponse{Version: version}, nil
}

func (a *GrpcAdapter) DeleteState(ctx context.Context, req *runtimev1.DeleteStateRequest) (*runtimev1.DeleteStateResponse, error) {
	if err := a.engine.DeleteState(ctx, req.Key); err != nil {
		return nil, toStatus(err)
	}
	return &runtimev1.DeleteStateResponse{Success: true}, nil
}

// --- Status ---

func (a *GrpcAdapter) Status(_ context.Context, _ *runtimev1.StatusRequest) (*runtimev1.StatusResponse, error) {
	connected := true
	var limits *runtimev1.PayloadLimits
	if a.status != nil {
		connected = a.status.BrokerConnected()
		p := a.status.PayloadLimits()
		limits = &runtimev1.PayloadLimits{
			MaxPayloadBytes:    p.MaxPayloadBytes,
			MaxMetadataBytes:   payload.MaxApplicationMetadataBytes,
			MaxMetadataEntries: payload.MaxApplicationMetadataEntries,
		}
	}
	return &runtimev1.StatusResponse{
		BrokerConnected: connected,
		InstanceId:      a.instanceID,
		PayloadLimits:   limits,
	}, nil
}

// toStatus maps the engine's transport-neutral failure taxonomy to
// canonical gRPC status codes.
func toStatus(err error) error {
	var handlerErr *engine.HandlerError
	switch {
	case errors.As(err, &handlerErr):
		return status.Error(codes.Unknown, handlerErr.Message)
	case errors.Is(err, engine.ErrAdmissionDenied):
		return status.Error(codes.PermissionDenied, err.Error())
	case errors.Is(err, engine.ErrInvalidArgument):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, ports.ErrTooLarge):
		return status.Error(codes.ResourceExhausted, err.Error())
	case errors.Is(err, payload.ErrBrokerIncompatible):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, ports.ErrNoResponder):
		return status.Error(codes.Unavailable, err.Error())
	case errors.Is(err, ports.ErrBrokerUnavailable):
		return status.Error(codes.Unavailable, err.Error())
	case errors.Is(err, ports.ErrKeyNotFound):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, ports.ErrVersionConflict):
		return status.Error(codes.Aborted, err.Error())
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, err.Error())
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, err.Error())
	default:
		return status.Error(codes.Internal, err.Error())
	}
}
