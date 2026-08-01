package clienttest

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	qunerve "github.com/qunerve/qunerve/pkg/sdk/go"
)

// observedCaller is what one invocation reported about who called it.
type observedCaller struct {
	identity     qunerve.Caller
	invocationID string
}

// Run exercises the full Client scenario set against two clients attached to
// the same broker: B serves and subscribes, A invokes and publishes, state
// flows across both. Callers own client construction and teardown.
func Run(t *testing.T, clientA, clientB qunerve.Client) {
	// What the most recent invocation told the handler about its caller,
	// recorded so a subtest can assert on it after the fact.
	var lastCaller atomic.Pointer[observedCaller]

	// Service B serves "notification-service" for the whole run.
	serveCtx, stopServing := context.WithCancel(context.Background())
	defer stopServing()
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- clientB.Serve(serveCtx, "notification-service", func(_ context.Context, inv qunerve.Invocation) ([]byte, error) {
			lastCaller.Store(&observedCaller{identity: inv.Caller, invocationID: inv.CallerInvocationID})
			if inv.Method == "explode" {
				return nil, errors.New("downstream failure")
			}
			return fmt.Appendf(nil, "sent:%s", inv.Payload), nil
		})
	}()
	waitInvocable(t, clientA, "notification-service")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	t.Run("invoke", func(t *testing.T) {
		payload, _, err := clientA.Invoke(ctx, "notification-service", "send_confirmation", []byte("TX1"), nil)
		if err != nil {
			t.Fatalf("Invoke: %v", err)
		}
		if string(payload) != "sent:TX1" {
			t.Errorf("payload = %q", payload)
		}
	})

	// Caller identity reads the same in both modes. These clients hold no
	// identity material, so the call carries no assertion and the handler
	// must see the unverified zero value rather than a partially filled one
	// — the shape a deployment admitting unasserted calls delivers.
	t.Run("caller identity on an unasserted call", func(t *testing.T) {
		if _, _, err := clientA.Invoke(ctx, "notification-service", "who_called", []byte("x"), nil); err != nil {
			t.Fatalf("Invoke: %v", err)
		}
		got := lastCaller.Load()
		if got == nil {
			t.Fatal("the handler recorded no caller")
		}
		if got.identity.Verified || got.identity.NodeID != "" || got.identity.ServiceName != "" {
			t.Errorf("caller = %+v, want the unverified zero value", got.identity)
		}
		if got.invocationID != "" {
			t.Errorf("caller invocation ID = %q beside an unverified caller, want empty", got.invocationID)
		}
	})

	t.Run("invoke handler error", func(t *testing.T) {
		_, _, err := clientA.Invoke(ctx, "notification-service", "explode", nil, nil)
		var he *qunerve.HandlerError
		if !errors.As(err, &he) {
			t.Fatalf("err = %v, want *HandlerError", err)
		}
		if he.Message != "downstream failure" {
			t.Errorf("message = %q", he.Message)
		}
	})

	t.Run("invoke unregistered service", func(t *testing.T) {
		_, _, err := clientA.Invoke(ctx, "ghost", "m", nil, nil)
		if !errors.Is(err, qunerve.ErrUnavailable) {
			t.Fatalf("err = %v, want ErrUnavailable", err)
		}
	})

	t.Run("pubsub", func(t *testing.T) {
		subCtx, stopSub := context.WithCancel(ctx)
		defer stopSub()

		received := make(chan qunerve.Event, 1)
		var subErr atomic.Pointer[error]
		go func() {
			err := clientB.Subscribe(subCtx, "orders.created", "workers", func(_ context.Context, ev qunerve.Event) error {
				received <- ev
				return nil
			})
			subErr.Store(&err)
		}()

		// Publish with retry: consumer setup on B may still be settling.
		var id string
		var err error
		deadline := time.Now().Add(5 * time.Second)
		for {
			id, err = clientA.Publish(ctx, "orders.created", []byte(`{"order":"TX1"}`), map[string]string{"origin": "a"})
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("Publish: %v", err)
			}
			time.Sleep(20 * time.Millisecond)
		}
		if id == "" {
			t.Error("empty message id")
		}

		select {
		case ev := <-received:
			if string(ev.Payload) != `{"order":"TX1"}` || ev.Metadata["origin"] != "a" {
				t.Errorf("event = %+v", ev)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("event never delivered")
		}

		stopSub()
		deadline = time.Now().Add(2 * time.Second)
		for subErr.Load() == nil && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if errp := subErr.Load(); errp == nil {
			t.Fatal("Subscribe did not return after context cancel")
		} else if *errp != nil {
			t.Errorf("Subscribe returned %v after cancel, want nil", *errp)
		}
	})

	t.Run("state", func(t *testing.T) {
		if _, err := clientA.GetState(ctx, "cart:1"); !errors.Is(err, qunerve.ErrNotFound) {
			t.Fatalf("GetState(missing) = %v, want ErrNotFound", err)
		}

		v1, err := clientA.SetState(ctx, "cart:1", []byte("one"), 0)
		if err != nil {
			t.Fatalf("SetState: %v", err)
		}

		st, err := clientB.GetState(ctx, "cart:1")
		if err != nil || string(st.Value) != "one" || st.Version != v1 {
			t.Fatalf("GetState = (%+v, %v)", st, err)
		}

		if _, err := clientB.SetState(ctx, "cart:1", []byte("two"), v1); err != nil {
			t.Fatalf("CAS: %v", err)
		}
		if _, err := clientA.SetState(ctx, "cart:1", []byte("three"), v1); !errors.Is(err, qunerve.ErrConflict) {
			t.Fatalf("stale CAS = %v, want ErrConflict", err)
		}

		if err := clientA.DeleteState(ctx, "cart:1"); err != nil {
			t.Fatalf("DeleteState: %v", err)
		}
		if err := clientA.DeleteState(ctx, "cart:1"); err != nil {
			t.Fatalf("repeat DeleteState: %v", err)
		}
	})

	t.Run("validation", func(t *testing.T) {
		if _, err := clientA.Publish(ctx, "", nil, nil); !errors.Is(err, qunerve.ErrInvalidArgument) {
			t.Errorf("empty topic = %v, want ErrInvalidArgument", err)
		}
	})

	// Both modes enforce the same payload policy and must report a breach
	// with the same sentinel: an application that switches modes should not
	// have to learn a second error taxonomy.
	t.Run("payload limits", func(t *testing.T) {
		for name, c := range map[string]qunerve.Client{"A": clientA, "B": clientB} {
			limits, err := c.Limits(ctx)
			if err != nil {
				t.Fatalf("client %s Limits: %v", name, err)
			}
			if limits.MaxPayloadBytes <= 0 {
				t.Fatalf("client %s reported max payload %d", name, limits.MaxPayloadBytes)
			}
			oversize := make([]byte, limits.MaxPayloadBytes+1)
			if _, _, err := c.Invoke(ctx, "order-service", "m", oversize, nil); !errors.Is(err, qunerve.ErrTooLarge) {
				t.Errorf("client %s oversize Invoke = %v, want ErrTooLarge", name, err)
			}
			if _, err := c.Publish(ctx, "orders", oversize, nil); !errors.Is(err, qunerve.ErrTooLarge) {
				t.Errorf("client %s oversize Publish = %v, want ErrTooLarge", name, err)
			}
			if _, err := c.SetState(ctx, "big", oversize, 0); !errors.Is(err, qunerve.ErrTooLarge) {
				t.Errorf("client %s oversize SetState = %v, want ErrTooLarge", name, err)
			}
		}
	})

	// Budget classification is by exact key, not by prefix: an application
	// that names its metadata to look runtime-injected must still be held
	// to the bound it was advertised.
	t.Run("metadata budget is not evadable by key name", func(t *testing.T) {
		md := map[string]string{}
		for i := 0; i <= 64; i++ {
			md[fmt.Sprintf("qunerve-mine-%d", i)] = "v"
		}
		if _, _, err := clientA.Invoke(ctx, "order-service", "m", nil, md); !errors.Is(err, qunerve.ErrTooLarge) {
			t.Errorf("runtime-looking metadata keys = %v, want ErrTooLarge", err)
		}
	})

	// Stopping Serve via context must return cleanly.
	stopServing()
	select {
	case err := <-serveDone:
		if err != nil {
			t.Errorf("Serve returned %v after cancel, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("Serve did not return after context cancel")
	}
}

// waitInvocable polls until service answers invocations — queue-group
// interest takes a moment to propagate after Serve registers.
func waitInvocable(t *testing.T, c qunerve.Client, service string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, _, err := c.Invoke(ctx, service, "ping", nil, nil)
		cancel()
		if err == nil || errors.As(err, new(*qunerve.HandlerError)) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("service %q never became invocable: %v", service, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
