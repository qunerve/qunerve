package engine

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/ports"
)

func TestDispatchLocalRoundTrip(t *testing.T) {
	e, _, _ := newEngine()
	ctx := context.Background()

	session, err := e.Register(ctx, "order-service")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	defer session.Close()
	serveEcho(t, session)

	payload, meta, err := e.DispatchLocal(ctx, "order-service", "process", []byte("hi"), map[string]string{"app-key": "v"}, nil)
	if err != nil {
		t.Fatalf("DispatchLocal: %v", err)
	}
	if string(payload) != "echo:hi" {
		t.Errorf("payload = %q", payload)
	}
	if meta["served-method"] != "process" {
		t.Errorf("callee did not see method; reply meta = %v", meta)
	}
}

func TestDispatchLocalNoResponder(t *testing.T) {
	e, _, _ := newEngine()

	_, _, err := e.DispatchLocal(context.Background(), "ghost-service", "m", nil, nil, nil)
	if !errors.Is(err, ports.ErrNoResponder) {
		t.Fatalf("err = %v, want ErrNoResponder", err)
	}
}

func TestDispatchLocalAfterCloseIsNoResponder(t *testing.T) {
	e, _, _ := newEngine()
	ctx := context.Background()

	session, err := e.Register(ctx, "svc")
	if err != nil {
		t.Fatal(err)
	}
	if err := session.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	_, _, err = e.DispatchLocal(ctx, "svc", "m", nil, nil, nil)
	if !errors.Is(err, ports.ErrNoResponder) {
		t.Fatalf("err = %v, want ErrNoResponder", err)
	}
}

func TestDispatchLocalHandlerError(t *testing.T) {
	e, _, _ := newEngine()
	ctx := context.Background()

	session, err := e.Register(ctx, "svc")
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	go func() {
		inv := <-session.Invocations()
		session.Complete(inv.ID, InvocationReply{Err: "boom"}) //nolint:errcheck
	}()

	_, _, err = e.DispatchLocal(ctx, "svc", "m", nil, nil, nil)
	var herr *HandlerError
	if !errors.As(err, &herr) || herr.Message != "boom" {
		t.Fatalf("err = %v, want HandlerError{boom}", err)
	}
}

func TestDispatchLocalContextCancelled(t *testing.T) {
	e, _, _ := newEngine()

	session, err := e.Register(context.Background(), "svc")
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	// The application receives the invocation but never completes it; the
	// caller's context expiring must unblock the dispatch with ctx.Err().
	received := make(chan struct{})
	go func() {
		<-session.Invocations()
		close(received)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, _, err := e.DispatchLocal(ctx, "svc", "m", nil, nil, nil)
		errCh <- err
	}()

	<-received
	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("DispatchLocal did not unblock on context cancellation")
	}
}

func TestDispatchLocalLateCompleteIsHarmless(t *testing.T) {
	e, _, _ := newEngine()

	session, err := e.Register(context.Background(), "svc")
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	invCh := make(chan Invocation, 1)
	go func() { invCh <- <-session.Invocations() }()

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, _, err := e.DispatchLocal(ctx, "svc", "m", nil, nil, nil)
		errCh <- err
	}()

	inv := <-invCh
	cancel()
	if err := <-errCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("dispatch err = %v, want context.Canceled", err)
	}

	// A Complete arriving after the caller gave up must stay valid — an
	// unknown-ID error here would tear down the app's Serve stream.
	if err := session.Complete(inv.ID, InvocationReply{Payload: []byte("late")}); err != nil {
		t.Fatalf("late Complete rejected: %v", err)
	}
}

func TestDispatchLocalRoundRobinAcrossInstances(t *testing.T) {
	e, _, _ := newEngine()
	ctx := context.Background()

	tagged := func(tag string) *ServeSession {
		s, err := e.Register(ctx, "svc")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for inv := range s.Invocations() {
				s.Complete(inv.ID, InvocationReply{Payload: []byte(tag)}) //nolint:errcheck
			}
		}()
		return s
	}
	a := tagged("a")
	defer a.Close()
	b := tagged("b")
	defer b.Close()

	seen := map[string]int{}
	for range 4 {
		payload, _, err := e.DispatchLocal(ctx, "svc", "m", nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		seen[string(payload)]++
	}
	if seen["a"] != 2 || seen["b"] != 2 {
		t.Fatalf("round-robin distribution = %v, want a:2 b:2", seen)
	}
}

func TestDispatchLocalValidatesServiceName(t *testing.T) {
	e, _, _ := newEngine()

	_, _, err := e.DispatchLocal(context.Background(), "Bad_Name", "m", nil, nil, nil)
	if !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("err = %v, want ErrInvalidArgument", err)
	}
}

func TestReservedNamesRejected(t *testing.T) {
	// "qunerve" is reserved for the runtime: apps may not register it as a
	// service or use it as a topic's first segment.
	e, _, _ := newEngine()
	ctx := context.Background()

	if _, err := e.Register(ctx, "qunerve"); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("Register(qunerve) err = %v, want ErrInvalidArgument", err)
	}
	if _, _, err := e.Invoke(ctx, "qunerve", "m", nil, nil); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("Invoke(qunerve) err = %v, want ErrInvalidArgument", err)
	}
	for _, topic := range []string{"qunerve", "qunerve.control.block"} {
		if _, err := e.Publish(ctx, topic, nil, nil); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("Publish(%q) err = %v, want ErrInvalidArgument", topic, err)
		}
		if _, err := e.Subscribe(ctx, topic, "g", func(Event) error { return nil }); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("Subscribe(%q) err = %v, want ErrInvalidArgument", topic, err)
		}
	}

	// A name merely containing "qunerve" is fine — only the exact reserved
	// segment is blocked.
	if _, err := e.Register(ctx, "qunerve-demo"); err != nil {
		t.Errorf("Register(qunerve-demo) err = %v, want nil", err)
	}
	if _, err := e.Publish(ctx, "qunervey.events", nil, nil); err != nil {
		t.Errorf("Publish(qunervey.events) err = %v, want nil", err)
	}
}

func TestReservedStateKeyPrefixRejected(t *testing.T) {
	// `qunerve:` state keys belong to the runtime.
	e, _, _ := newEngine()
	ctx := context.Background()

	if _, _, err := e.GetState(ctx, "qunerve:internal"); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("GetState err = %v, want ErrInvalidArgument", err)
	}
	if _, err := e.SetState(ctx, "qunerve:internal", nil, 0); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("SetState err = %v, want ErrInvalidArgument", err)
	}
	if err := e.DeleteState(ctx, "qunerve:internal"); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("DeleteState err = %v, want ErrInvalidArgument", err)
	}
	// Keys merely containing the string stay legal.
	if _, err := e.SetState(ctx, "order:qunerve:x", []byte("v"), 0); err != nil {
		t.Errorf("SetState(order:qunerve:x) err = %v, want nil", err)
	}
}
