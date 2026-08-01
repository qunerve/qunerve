package payload

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/qunerve/qunerve/internal/core/engine"
	"github.com/qunerve/qunerve/internal/ports"
)

// fakeTransport sizes metadata as the plain sum of its keys and values,
// which is enough to exercise the budgets without depending on any
// broker's encoding.
type fakeTransport struct{ incompatible bool }

func (f fakeTransport) MetadataOverhead(md map[string]string) int64 {
	var n int64
	for k, v := range md {
		n += int64(len(k) + len(v))
	}
	return n
}

func (f fakeTransport) BrokerIncompatible() bool { return f.incompatible }

// recordingEngine captures what reached the inner engine, so a test can
// assert both that a call passed the check and what it carried.
type recordingEngine struct {
	engine.Engine
	invoked  bool
	metadata map[string]string
}

func (r *recordingEngine) Invoke(_ context.Context, _, _ string, _ []byte, md map[string]string) ([]byte, map[string]string, error) {
	r.invoked = true
	r.metadata = md
	return nil, nil, nil
}

func (r *recordingEngine) Publish(_ context.Context, _ string, _ []byte, md map[string]string) (string, error) {
	r.invoked = true
	r.metadata = md
	return "1", nil
}

func (r *recordingEngine) SetState(context.Context, string, []byte, int64) (int64, error) {
	r.invoked = true
	return 1, nil
}

func newSized(t *testing.T, limit int64, tr Transport) (engine.Engine, *recordingEngine) {
	t.Helper()
	inner := &recordingEngine{}
	return WrapEngine(inner, Policy{MaxPayloadBytes: limit}, tr), inner
}

func TestPayloadAtTheLimitPasses(t *testing.T) {
	e, inner := newSized(t, 1024, fakeTransport{})
	if _, _, err := e.Invoke(context.Background(), "svc", "m", make([]byte, 1024), nil); err != nil {
		t.Fatalf("payload at exactly the limit rejected: %v", err)
	}
	if !inner.invoked {
		t.Fatal("call did not reach the inner engine")
	}
}

func TestOversizePayloadIsRejectedBeforeTheEngine(t *testing.T) {
	e, inner := newSized(t, 1024, fakeTransport{})
	_, _, err := e.Invoke(context.Background(), "svc", "m", make([]byte, 1025), nil)
	if !errors.Is(err, ports.ErrTooLarge) {
		t.Fatalf("err = %v, want ports.ErrTooLarge", err)
	}
	if inner.invoked {
		t.Fatal("oversize payload reached the inner engine")
	}
	// Both sizes must appear: a developer should not have to bisect to find
	// the boundary.
	for _, want := range []string{"1025", "1024"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %s", err, want)
		}
	}
}

func TestPublishAndSetStateShareTheLimit(t *testing.T) {
	e, _ := newSized(t, 16, fakeTransport{})
	if _, err := e.Publish(context.Background(), "topic", make([]byte, 17), nil); !errors.Is(err, ports.ErrTooLarge) {
		t.Errorf("Publish err = %v, want ports.ErrTooLarge", err)
	}
	if _, err := e.SetState(context.Background(), "k", make([]byte, 17), 0); !errors.Is(err, ports.ErrTooLarge) {
		t.Errorf("SetState err = %v, want ports.ErrTooLarge", err)
	}
}

func TestOversizeIdentifiersAreRejected(t *testing.T) {
	e, _ := newSized(t, 1024, fakeTransport{})
	long := strings.Repeat("a", MaxIdentifierBytes+1)
	if _, _, err := e.Invoke(context.Background(), long, "m", nil, nil); !errors.Is(err, ports.ErrTooLarge) {
		t.Errorf("oversize service name err = %v, want ports.ErrTooLarge", err)
	}
	if _, _, err := e.Invoke(context.Background(), "svc", long, nil, nil); !errors.Is(err, ports.ErrTooLarge) {
		t.Errorf("oversize method err = %v, want ports.ErrTooLarge", err)
	}
}

func TestApplicationMetadataBoundsAreEnforced(t *testing.T) {
	e, _ := newSized(t, 1024, fakeTransport{})

	tooMany := map[string]string{}
	for i := range MaxApplicationMetadataEntries + 1 {
		tooMany["k"+strconv.Itoa(i)] = "v"
	}
	if _, _, err := e.Invoke(context.Background(), "svc", "m", nil, tooMany); !errors.Is(err, ports.ErrTooLarge) {
		t.Errorf("entry-count overflow err = %v, want ports.ErrTooLarge", err)
	}

	tooBig := map[string]string{"k": strings.Repeat("v", MaxApplicationMetadataBytes)}
	if _, _, err := e.Invoke(context.Background(), "svc", "m", nil, tooBig); !errors.Is(err, ports.ErrTooLarge) {
		t.Errorf("byte overflow err = %v, want ports.ErrTooLarge", err)
	}
}

// Trace context is injected by the runtime before the check runs. Counting
// it against the application's budget would reject a caller for metadata it
// never supplied, so the two budgets are separate.
func TestRuntimeMetadataDoesNotConsumeTheApplicationBudget(t *testing.T) {
	e, inner := newSized(t, 1024, fakeTransport{})

	md := map[string]string{}
	for i := range MaxApplicationMetadataEntries {
		md["k"+strconv.Itoa(i)] = "v"
	}
	md["traceparent"] = "00-trace-span-01"
	md["qunerve-method"] = "charge"

	if _, _, err := e.Invoke(context.Background(), "svc", "m", nil, md); err != nil {
		t.Fatalf("application metadata at its bound rejected once trace context was added: %v", err)
	}
	if inner.metadata["traceparent"] == "" {
		t.Error("trace context was dropped while within its own budget")
	}
}

// Baggage is unbounded by design. It is trimmed rather than rejected: it is
// observability data the application neither supplied nor can correct.
func TestOversizeRuntimeMetadataIsTrimmedNotRejected(t *testing.T) {
	e, inner := newSized(t, 1024, fakeTransport{})

	md := map[string]string{
		"app":         "value",
		"traceparent": "00-trace-span-01",
		"baggage":     strings.Repeat("x", MaxRuntimeMetadataBytes+1),
	}
	if _, _, err := e.Invoke(context.Background(), "svc", "m", nil, md); err != nil {
		t.Fatalf("oversize trace baggage failed the call instead of being trimmed: %v", err)
	}
	if _, ok := inner.metadata["baggage"]; ok {
		t.Error("baggage survived past its budget")
	}
	if inner.metadata["app"] != "value" {
		t.Error("application metadata was lost while trimming runtime metadata")
	}
	if inner.metadata["traceparent"] == "" {
		t.Error("traceparent was dropped although baggage alone exceeded the budget")
	}
}

func TestIncompatibleBrokerFailsClosed(t *testing.T) {
	e, inner := newSized(t, 1024, fakeTransport{incompatible: true})
	_, _, err := e.Invoke(context.Background(), "svc", "m", nil, nil)
	if !errors.Is(err, ErrBrokerIncompatible) {
		t.Fatalf("err = %v, want ErrBrokerIncompatible", err)
	}
	if inner.invoked {
		t.Fatal("call proceeded against a broker that cannot carry the policy")
	}
}
