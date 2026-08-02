package tracing

import (
	"context"
	"fmt"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc/metadata"
)

// Tracing carries the sidecar's tracer and propagator. The zero-value-like
// Disabled() instance is safe everywhere and does nothing.
type Tracing struct {
	enabled  bool
	tracer   trace.Tracer
	prop     propagation.TextMapPropagator
	shutdown func(context.Context) error
}

// Disabled returns a no-op Tracing.
func Disabled() *Tracing {
	return &Tracing{tracer: noop.NewTracerProvider().Tracer("qunerve")}
}

// Identity names the telemetry emitter: the node plus whatever the
// application declared about itself. Zero-value fields are omitted from
// the resource; an all-zero Identity reproduces the anonymous MVP behavior.
type Identity struct {
	NodeID     string
	Service    string            // service.name; empty falls back to "qunerve-sidecar"
	Version    string            // service.version
	InstanceID string            // service.instance.id
	Labels     map[string]string // qunerve.label.<key>
}

// resourceAttributes maps an Identity onto OTel semantic conventions.
func (id Identity) resourceAttributes() []attribute.KeyValue {
	service := id.Service
	if service == "" {
		service = "qunerve-sidecar"
	}
	attrs := []attribute.KeyValue{
		semconv.ServiceName(service),
		attribute.String("qunerve.node.id", id.NodeID),
	}
	if id.Version != "" {
		attrs = append(attrs, semconv.ServiceVersion(id.Version))
	}
	if id.InstanceID != "" {
		attrs = append(attrs, semconv.ServiceInstanceID(id.InstanceID))
	}
	for k, v := range id.Labels {
		attrs = append(attrs, attribute.String("qunerve.label."+k, v))
	}
	return attrs
}

// Init builds an OTLP/gRPC exporter pipeline for the given endpoint
// (tracing.otlp_endpoint), attributing spans to id.
func Init(ctx context.Context, otlpEndpoint string, id Identity) (*Tracing, error) {
	exp, err := otlptracegrpc.New(ctx,
		otlptracegrpc.WithEndpoint(otlpEndpoint),
		otlptracegrpc.WithInsecure(),
	)
	if err != nil {
		return nil, fmt.Errorf("create OTLP exporter: %w", err)
	}

	// Schemaless: merging with resource.Default() conflicts whenever its
	// semconv schema version differs from the one compiled in here.
	res := resource.NewSchemaless(id.resourceAttributes()...)

	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exp),
		sdktrace.WithResource(res),
	)
	return &Tracing{
		enabled:  true,
		tracer:   tp.Tracer("github.com/qunerve/qunerve"),
		prop:     propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}),
		shutdown: tp.Shutdown,
	}, nil
}

// Shutdown flushes pending spans. Safe on a disabled instance.
func (t *Tracing) Shutdown(ctx context.Context) error {
	if t.shutdown == nil {
		return nil
	}
	return t.shutdown(ctx)
}

// ExtractGRPC pulls distributed trace context from incoming gRPC metadata.
func (t *Tracing) ExtractGRPC(ctx context.Context) context.Context {
	if !t.enabled {
		return ctx
	}
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return ctx
	}
	return t.prop.Extract(ctx, grpcCarrier(md))
}

// ExtractMap pulls trace context from Qunerve message metadata (the callee /
// consumer side of a broker hop).
func (t *Tracing) ExtractMap(ctx context.Context, meta map[string]string) context.Context {
	if !t.enabled || meta == nil {
		return ctx
	}
	return t.prop.Extract(ctx, propagation.MapCarrier(meta))
}

// Start opens a span. On a disabled instance it returns a no-op span.
func (t *Tracing) Start(ctx context.Context, name string, kind trace.SpanKind, attrs ...attribute.KeyValue) (context.Context, trace.Span) {
	return t.tracer.Start(ctx, name, trace.WithSpanKind(kind), trace.WithAttributes(attrs...))
}

// InjectMap returns metadata with the current trace context appended, for
// the broker connector to carry as outbound message headers. The input map
// is not mutated.
func (t *Tracing) InjectMap(ctx context.Context, meta map[string]string) map[string]string {
	if !t.enabled {
		return meta
	}
	out := make(map[string]string, len(meta)+2)
	for k, v := range meta {
		out[k] = v
	}
	t.prop.Inject(ctx, propagation.MapCarrier(out))
	return out
}

// End finishes a span, recording err as its status.
func End(span trace.Span, err error) {
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
	}
	span.End()
}

// grpcCarrier adapts gRPC metadata to a TextMapCarrier.
type grpcCarrier metadata.MD

func (c grpcCarrier) Get(key string) string {
	vals := metadata.MD(c).Get(key)
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

func (c grpcCarrier) Set(key, value string) { metadata.MD(c).Set(key, value) }

func (c grpcCarrier) Keys() []string {
	keys := make([]string, 0, len(c))
	for k := range c {
		keys = append(keys, k)
	}
	return keys
}
