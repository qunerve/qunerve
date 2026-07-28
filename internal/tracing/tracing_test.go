package tracing

import (
	"context"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/metadata"
)

// testTracing builds an enabled Tracing over an in-memory exporter.
func testTracing() (*Tracing, *tracetest.InMemoryExporter) {
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
	return &Tracing{
		enabled:  true,
		tracer:   tp.Tracer("test"),
		prop:     propagation.TraceContext{},
		shutdown: tp.Shutdown,
	}, exp
}

func TestInjectMapCarriesW3CContext(t *testing.T) {
	tr, exp := testTracing()

	ctx, span := tr.Start(context.Background(), "qunerve.invoke order-service", trace.SpanKindClient)
	meta := tr.InjectMap(ctx, map[string]string{"app-key": "v"})
	End(span, nil)

	tp, ok := meta["traceparent"]
	if !ok {
		t.Fatalf("traceparent missing from injected metadata: %v", meta)
	}
	if meta["app-key"] != "v" {
		t.Error("existing metadata lost during injection")
	}

	spans := exp.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("exported %d spans, want 1", len(spans))
	}
	if !strings.Contains(tp, spans[0].SpanContext.TraceID().String()) {
		t.Errorf("traceparent %q does not carry exported trace id %s", tp, spans[0].SpanContext.TraceID())
	}
}

func TestExtractMapContinuesTrace(t *testing.T) {
	tr, exp := testTracing()

	// Caller side: span + inject.
	ctx, callerSpan := tr.Start(context.Background(), "caller", trace.SpanKindClient)
	meta := tr.InjectMap(ctx, nil)
	End(callerSpan, nil)

	// Callee side: extract from message metadata, child span joins the trace.
	calleeCtx := tr.ExtractMap(context.Background(), meta)
	_, calleeSpan := tr.Start(calleeCtx, "callee", trace.SpanKindServer)
	End(calleeSpan, nil)

	spans := exp.GetSpans()
	if len(spans) != 2 {
		t.Fatalf("exported %d spans, want 2", len(spans))
	}
	if spans[0].SpanContext.TraceID() != spans[1].SpanContext.TraceID() {
		t.Error("callee span did not join the caller's trace")
	}
	if spans[1].Parent.SpanID() != spans[0].SpanContext.SpanID() {
		t.Error("callee span is not a child of the caller span")
	}
}

func TestExtractGRPC(t *testing.T) {
	tr, _ := testTracing()

	// Build a valid traceparent by injecting from a live span.
	ctx, span := tr.Start(context.Background(), "origin", trace.SpanKindClient)
	carrier := propagation.MapCarrier{}
	tr.prop.Inject(ctx, carrier)
	End(span, nil)

	md := metadata.New(map[string]string{"traceparent": carrier["traceparent"]})
	inCtx := metadata.NewIncomingContext(context.Background(), md)

	got := trace.SpanContextFromContext(tr.ExtractGRPC(inCtx))
	if !got.IsValid() {
		t.Fatal("no span context extracted from gRPC metadata")
	}
	want := trace.SpanContextFromContext(ctx).TraceID()
	if got.TraceID() != want {
		t.Errorf("extracted trace id %s, want %s", got.TraceID(), want)
	}
}

func TestInitBuildsPipeline(t *testing.T) {
	// The OTLP gRPC exporter connects lazily, so Init must succeed without a
	// live collector — this is exactly the daemon's startup path.
	tr, err := Init(context.Background(), "127.0.0.1:4317", Identity{NodeID: "node-test"})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	ctx, span := tr.Start(context.Background(), "x", trace.SpanKindClient)
	if meta := tr.InjectMap(ctx, nil); meta["traceparent"] == "" {
		t.Error("enabled Init pipeline did not inject traceparent")
	}
	End(span, nil)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tr.Shutdown(shutdownCtx) //nolint:errcheck // flush may fail without a collector; must not hang
}

func TestIdentityResourceAttributes(t *testing.T) {
	attrs := func(id Identity) map[string]string {
		out := map[string]string{}
		for _, kv := range id.resourceAttributes() {
			out[string(kv.Key)] = kv.Value.AsString()
		}
		return out
	}

	t.Run("anonymous falls back to sidecar identity", func(t *testing.T) {
		got := attrs(Identity{NodeID: "n1"})
		if got["service.name"] != "qunerve-sidecar" || got["qunerve.node.id"] != "n1" {
			t.Errorf("attrs = %v", got)
		}
		if _, ok := got["service.version"]; ok {
			t.Error("empty version was stamped")
		}
	})

	t.Run("declared identity is stamped on semconv slots", func(t *testing.T) {
		got := attrs(Identity{
			NodeID: "n1", Service: "inventory-service", Version: "1.4.2",
			InstanceID: "abc-123", Labels: map[string]string{"team": "core"},
		})
		want := map[string]string{
			"service.name":        "inventory-service",
			"service.version":     "1.4.2",
			"service.instance.id": "abc-123",
			"qunerve.label.team":  "core",
			"qunerve.node.id":     "n1",
		}
		for k, v := range want {
			if got[k] != v {
				t.Errorf("%s = %q, want %q", k, got[k], v)
			}
		}
	})
}

func TestDisabledIsNoOp(t *testing.T) {
	tr := Disabled()

	ctx, span := tr.Start(context.Background(), "x", trace.SpanKindClient)
	End(span, nil)

	meta := map[string]string{"k": "v"}
	out := tr.InjectMap(ctx, meta)
	if _, ok := out["traceparent"]; ok {
		t.Error("disabled tracing injected a traceparent")
	}
	if tr.ExtractMap(context.Background(), meta) == nil {
		t.Error("ExtractMap returned nil context")
	}
	if err := tr.Shutdown(context.Background()); err != nil {
		t.Errorf("Shutdown on disabled: %v", err)
	}
}
