package natsadapter

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/ports"
	"github.com/qunerve/qunerve/test/natstest"
)

func newRegistry(t *testing.T, url string) ports.EndpointRegistry {
	t.Helper()
	a := connect(t, url)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	reg, err := a.EndpointRegistry(ctx)
	if err != nil {
		t.Fatalf("EndpointRegistry: %v", err)
	}
	return reg
}

// eventCollector gathers watch deliveries for assertion.
type eventCollector struct {
	mu     sync.Mutex
	events []ports.EndpointEvent
}

func (c *eventCollector) handle(ev ports.EndpointEvent) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, ev)
}

func (c *eventCollector) find(instanceID string, deleted bool) *ports.EndpointEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range c.events {
		ev := c.events[i]
		if ev.Endpoint.InstanceID == instanceID && ev.Deleted == deleted {
			return &ev
		}
	}
	return nil
}

func TestRegistryWatchDeliversSnapshotThenDeltas(t *testing.T) {
	url := natstest.Start(t)
	reg := newRegistry(t, url)
	ctx := context.Background()

	// Announced before the watch starts: must arrive via the snapshot.
	pre := ports.PeerEndpoint{
		ServiceName: "order-service", InstanceID: "n1-aaaa",
		NodeID: "n1", Address: "10.0.0.1:9091", Generation: 1,
	}
	if err := reg.Announce(ctx, pre); err != nil {
		t.Fatalf("Announce: %v", err)
	}

	var got eventCollector
	sub, err := reg.Watch(ctx, got.handle)
	if err != nil {
		t.Fatalf("Watch: %v", err)
	}
	defer sub.Unsubscribe()

	waitFor(t, "snapshot entry", func() bool { return got.find("n1-aaaa", false) != nil })
	ev := got.find("n1-aaaa", false)
	if ev.Endpoint.NodeID != "n1" || ev.Endpoint.Address != "10.0.0.1:9091" || ev.Endpoint.Generation != 1 {
		t.Fatalf("snapshot endpoint = %+v", ev.Endpoint)
	}
	if ev.Endpoint.Revision == 0 {
		t.Fatal("snapshot entry carries no revision")
	}

	// Announced after the watch: must arrive as a delta.
	post := ports.PeerEndpoint{
		ServiceName: "payment-service", InstanceID: "n2-bbbb",
		NodeID: "n2", Address: "10.0.0.2:9091", Generation: 7,
	}
	if err := reg.Announce(ctx, post); err != nil {
		t.Fatalf("Announce: %v", err)
	}
	waitFor(t, "delta entry", func() bool { return got.find("n2-bbbb", false) != nil })

	// Retraction arrives as a deletion with an advancing revision.
	if err := reg.Retract(ctx, "payment-service", "n2-bbbb"); err != nil {
		t.Fatalf("Retract: %v", err)
	}
	waitFor(t, "deletion event", func() bool { return got.find("n2-bbbb", true) != nil })
	del := got.find("n2-bbbb", true)
	add := got.find("n2-bbbb", false)
	if del.Endpoint.Revision <= add.Endpoint.Revision {
		t.Fatalf("deletion revision %d does not advance past put revision %d",
			del.Endpoint.Revision, add.Endpoint.Revision)
	}
}

func TestRegistryRetractMissingIsNoOp(t *testing.T) {
	url := natstest.Start(t)
	reg := newRegistry(t, url)

	if err := reg.Retract(context.Background(), "ghost-service", "none"); err != nil {
		t.Fatalf("Retract of missing entry: %v", err)
	}
}
