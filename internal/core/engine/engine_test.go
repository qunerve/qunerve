package engine

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/ports"
)

// --- in-memory fakes ---

type fakeBroker struct {
	mu         sync.Mutex
	seq        int
	responders map[string]func(*ports.BrokerMessage) (*ports.BrokerMessage, error)
	subs       map[string][]func(*ports.BrokerMessage) error
	deliverErr []error // records handler results seen by the connector
}

func newFakeBroker() *fakeBroker {
	return &fakeBroker{
		responders: map[string]func(*ports.BrokerMessage) (*ports.BrokerMessage, error){},
		subs:       map[string][]func(*ports.BrokerMessage) error{},
	}
}

func (f *fakeBroker) Connect(context.Context, string) error { return nil }
func (f *fakeBroker) Close() error                          { return nil }

func (f *fakeBroker) Publish(_ context.Context, topic string, msg *ports.BrokerMessage) error {
	f.mu.Lock()
	f.seq++
	msg.ID = string(rune('0' + f.seq))
	handlers := append([]func(*ports.BrokerMessage) error(nil), f.subs[topic]...)
	f.mu.Unlock()

	for _, h := range handlers {
		err := h(&ports.BrokerMessage{ID: msg.ID, Topic: topic, Payload: msg.Payload, Metadata: msg.Metadata})
		f.mu.Lock()
		f.deliverErr = append(f.deliverErr, err)
		f.mu.Unlock()
	}
	return nil
}

func (f *fakeBroker) Subscribe(_ context.Context, topic, _ string, handler func(*ports.BrokerMessage) error) (ports.Subscription, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.subs[topic] = append(f.subs[topic], handler)
	return fakeSub{}, nil
}

func (f *fakeBroker) Request(_ context.Context, topic string, msg *ports.BrokerMessage) (*ports.BrokerMessage, error) {
	f.mu.Lock()
	h, ok := f.responders[topic]
	f.mu.Unlock()
	if !ok {
		return nil, ports.ErrNoResponder
	}
	return h(msg)
}

func (f *fakeBroker) Respond(_ context.Context, topic, _ string, handler func(*ports.BrokerMessage) (*ports.BrokerMessage, error)) (ports.Subscription, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.responders[topic] = handler
	return fakeSub{unsub: func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		delete(f.responders, topic)
	}}, nil
}

type fakeSub struct{ unsub func() }

func (s fakeSub) Unsubscribe() error {
	if s.unsub != nil {
		s.unsub()
	}
	return nil
}

type fakeState struct {
	mu   sync.Mutex
	data map[string]struct {
		value   []byte
		version int64
	}
}

func newFakeState() *fakeState {
	return &fakeState{data: map[string]struct {
		value   []byte
		version int64
	}{}}
}

func (f *fakeState) Get(_ context.Context, key string) ([]byte, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.data[key]
	if !ok {
		return nil, 0, ports.ErrKeyNotFound
	}
	return e.value, e.version, nil
}

func (f *fakeState) Set(_ context.Context, item *ports.StateItem) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e := f.data[item.Key]
	if item.ExpectedVersion != 0 && item.ExpectedVersion != e.version {
		return 0, ports.ErrVersionConflict
	}
	e.value = item.Value
	e.version++
	f.data[item.Key] = e
	return e.version, nil
}

func (f *fakeState) Delete(_ context.Context, key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.data, key)
	return nil
}

func newEngine() (Engine, *fakeBroker, *fakeState) {
	b := newFakeBroker()
	s := newFakeState()
	return NewEngine(b, s), b, s
}

// serveEcho runs a minimal application loop: answer every invocation by
// echoing the payload, tagging metadata, until the session closes.
func serveEcho(t *testing.T, session *ServeSession) {
	t.Helper()
	go func() {
		for inv := range session.Invocations() {
			session.Complete(inv.ID, InvocationReply{ //nolint:errcheck
				Payload:  append([]byte("echo:"), inv.Payload...),
				Metadata: map[string]string{"served-method": inv.Method},
			})
		}
	}()
}

// --- tests ---

func TestInvokeRoundTrip(t *testing.T) {
	e, _, _ := newEngine()
	ctx := context.Background()

	session, err := e.Register(ctx, "order-service")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	defer session.Close()
	serveEcho(t, session)

	payload, meta, err := e.Invoke(ctx, "order-service", "process", []byte("hi"), map[string]string{"traceparent": "00-x-y-01"})
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	if string(payload) != "echo:hi" {
		t.Errorf("payload = %q", payload)
	}
	if meta["served-method"] != "process" {
		t.Errorf("callee did not see method; reply meta = %v", meta)
	}
}

func TestInvokeStripsReservedMetadata(t *testing.T) {
	e, _, _ := newEngine()
	ctx := context.Background()

	session, err := e.Register(ctx, "svc")
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	var seen Invocation
	done := make(chan struct{})
	go func() {
		inv := <-session.Invocations()
		seen = inv
		session.Complete(inv.ID, InvocationReply{Payload: []byte("ok")}) //nolint:errcheck
		close(done)
	}()

	_, meta, err := e.Invoke(ctx, "svc", "m", nil, map[string]string{"app-key": "v"})
	if err != nil {
		t.Fatal(err)
	}
	<-done

	if seen.Metadata[metaMethod] != "" {
		t.Errorf("reserved key leaked to app: %v", seen.Metadata)
	}
	if seen.Metadata["app-key"] != "v" {
		t.Errorf("app metadata lost: %v", seen.Metadata)
	}
	if seen.Method != "m" {
		t.Errorf("Method = %q", seen.Method)
	}
	for k := range meta {
		if k == metaError || k == metaMethod || k == metaUnavailable {
			t.Errorf("reserved key %q leaked to caller", k)
		}
	}
}

func TestInvokeHandlerError(t *testing.T) {
	e, _, _ := newEngine()
	ctx := context.Background()

	session, err := e.Register(ctx, "svc")
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	go func() {
		inv := <-session.Invocations()
		session.Complete(inv.ID, InvocationReply{Err: "inventory exhausted"}) //nolint:errcheck
	}()

	_, _, err = e.Invoke(ctx, "svc", "m", nil, nil)
	var he *HandlerError
	if !errors.As(err, &he) {
		t.Fatalf("err = %v, want *HandlerError", err)
	}
	if he.Message != "inventory exhausted" {
		t.Errorf("handler message = %q", he.Message)
	}
}

func TestInvokeNoResponder(t *testing.T) {
	e, _, _ := newEngine()
	_, _, err := e.Invoke(context.Background(), "ghost", "m", nil, nil)
	if !errors.Is(err, ports.ErrNoResponder) {
		t.Fatalf("err = %v, want ErrNoResponder", err)
	}
}

func TestCloseFailsInFlightInvocations(t *testing.T) {
	e, _, _ := newEngine()
	ctx := context.Background()

	session, err := e.Register(ctx, "svc")
	if err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	go func() {
		_, _, err := e.Invoke(ctx, "svc", "m", nil, nil)
		errCh <- err
	}()

	// Take the invocation but never complete it; close instead.
	<-session.Invocations()
	session.Close() //nolint:errcheck

	select {
	case err := <-errCh:
		if !errors.Is(err, ports.ErrNoResponder) {
			t.Fatalf("in-flight invoke err = %v, want ErrNoResponder (unavailable)", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight invoke never failed back")
	}
}

func TestInvokeAfterCloseIsNoResponder(t *testing.T) {
	e, _, _ := newEngine()
	ctx := context.Background()
	session, err := e.Register(ctx, "svc")
	if err != nil {
		t.Fatal(err)
	}
	session.Close() //nolint:errcheck

	_, _, err = e.Invoke(ctx, "svc", "m", nil, nil)
	if !errors.Is(err, ports.ErrNoResponder) {
		t.Fatalf("err = %v, want ErrNoResponder after deregistration", err)
	}
}

func TestPublishSubscribe(t *testing.T) {
	e, b, _ := newEngine()
	ctx := context.Background()

	var events []Event
	if _, err := e.Subscribe(ctx, "orders.created", "workers", func(ev Event) error {
		events = append(events, ev)
		return nil
	}); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	id, err := e.Publish(ctx, "orders.created", []byte("data"), map[string]string{"k": "v"})
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if id == "" {
		t.Error("Publish returned empty message ID")
	}
	if len(events) != 1 || string(events[0].Payload) != "data" || events[0].Metadata["k"] != "v" {
		t.Fatalf("events = %+v", events)
	}
	if len(b.deliverErr) != 1 || b.deliverErr[0] != nil {
		t.Errorf("connector saw handler results %v, want [nil] (ack)", b.deliverErr)
	}
}

func TestSubscribeDeliverErrorReachesDriver(t *testing.T) {
	e, b, _ := newEngine()
	ctx := context.Background()

	if _, err := e.Subscribe(ctx, "t", "g", func(Event) error {
		return errors.New("app stream gone")
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Publish(ctx, "t", []byte("x"), nil); err != nil {
		t.Fatal(err)
	}
	// A deliver failure must reach the connector as a non-nil handler result so
	// the message is not acked — delivery is at-least-once, so an unacked
	// message is retried rather than lost.
	if len(b.deliverErr) != 1 || b.deliverErr[0] == nil {
		t.Errorf("connector saw handler results %v, want one non-nil (no ack)", b.deliverErr)
	}
}

func TestStateDelegation(t *testing.T) {
	e, _, _ := newEngine()
	ctx := context.Background()

	if _, _, err := e.GetState(ctx, "missing"); !errors.Is(err, ports.ErrKeyNotFound) {
		t.Errorf("GetState(missing) = %v, want ErrKeyNotFound", err)
	}

	v1, err := e.SetState(ctx, "k", []byte("a"), 0)
	if err != nil || v1 != 1 {
		t.Fatalf("SetState = (%d, %v)", v1, err)
	}
	if _, err := e.SetState(ctx, "k", []byte("b"), 99); !errors.Is(err, ports.ErrVersionConflict) {
		t.Errorf("stale CAS = %v, want ErrVersionConflict", err)
	}
	val, ver, err := e.GetState(ctx, "k")
	if err != nil || string(val) != "a" || ver != 1 {
		t.Fatalf("GetState = (%q, %d, %v)", val, ver, err)
	}
	if err := e.DeleteState(ctx, "k"); err != nil {
		t.Fatalf("DeleteState: %v", err)
	}
	if err := e.DeleteState(ctx, "k"); err != nil {
		t.Fatalf("idempotent delete: %v", err)
	}
}

func TestValidation(t *testing.T) {
	e, _, _ := newEngine()
	ctx := context.Background()

	cases := []struct {
		name string
		call func() error
	}{
		{"invoke empty service", func() error { _, _, err := e.Invoke(ctx, "", "m", nil, nil); return err }},
		{"invoke dotted service", func() error { _, _, err := e.Invoke(ctx, "a.b", "m", nil, nil); return err }},
		{"invoke uppercase service", func() error { _, _, err := e.Invoke(ctx, "Svc", "m", nil, nil); return err }},
		{"register bad service", func() error { _, err := e.Register(ctx, "no/slash"); return err }},
		{"publish empty topic", func() error { _, err := e.Publish(ctx, "", nil, nil); return err }},
		{"publish bad topic", func() error { _, err := e.Publish(ctx, "a..b", nil, nil); return err }},
		{"subscribe bad topic", func() error { _, err := e.Subscribe(ctx, ".x", "g", func(Event) error { return nil }); return err }},
		{"get empty key", func() error { _, _, err := e.GetState(ctx, ""); return err }},
		{"set empty key", func() error { _, err := e.SetState(ctx, "", nil, 0); return err }},
		{"delete empty key", func() error { return e.DeleteState(ctx, "") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.call(); !errors.Is(err, ErrInvalidArgument) {
				t.Errorf("err = %v, want ErrInvalidArgument", err)
			}
		})
	}
}
