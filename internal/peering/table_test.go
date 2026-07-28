package peering

import (
	"log/slog"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/ports"
)

func newTestTable() *routeTable {
	return newRouteTable(slog.New(slog.DiscardHandler))
}

func ep(svc, instance, node string, gen, rev uint64) ports.PeerEndpoint {
	return ports.PeerEndpoint{
		ServiceName: svc, InstanceID: instance, NodeID: node,
		Address: node + ":9091", Generation: gen, Revision: rev,
	}
}

func TestTablePickRoundRobin(t *testing.T) {
	tb := newTestTable()
	tb.Apply(ports.EndpointEvent{Endpoint: ep("svc", "i1", "n1", 1, 1)})
	tb.Apply(ports.EndpointEvent{Endpoint: ep("svc", "i2", "n2", 1, 2)})

	seen := map[string]int{}
	for range 4 {
		r := tb.Pick("svc")
		if r == nil {
			t.Fatal("Pick returned nil with two live routes")
		}
		seen[r.InstanceID]++
	}
	if seen["i1"] != 2 || seen["i2"] != 2 {
		t.Fatalf("round-robin distribution = %v", seen)
	}
}

func TestTableStaleRevisionCannotResurrectWithdrawnRoute(t *testing.T) {
	tb := newTestTable()
	tb.Apply(ports.EndpointEvent{Endpoint: ep("svc", "i1", "n1", 1, 5)})
	tb.Apply(ports.EndpointEvent{Endpoint: ep("svc", "i1", "n1", 1, 8), Deleted: true})

	// A replayed snapshot delivers the pre-deletion entry with its older
	// revision; it must be discarded.
	tb.Apply(ports.EndpointEvent{Endpoint: ep("svc", "i1", "n1", 1, 5)})
	if r := tb.Pick("svc"); r != nil {
		t.Fatalf("stale revision resurrected withdrawn route: %+v", r)
	}
}

func TestTableOlderGenerationDiscarded(t *testing.T) {
	tb := newTestTable()
	tb.Apply(ports.EndpointEvent{Endpoint: ep("svc", "i1", "n1", 10, 1)})
	// Higher revision but older endpoint generation: keep the newer endpoint.
	stale := ep("svc", "i1", "n-old", 5, 2)
	tb.Apply(ports.EndpointEvent{Endpoint: stale})

	r := tb.Pick("svc")
	if r == nil || r.NodeID != "n1" {
		t.Fatalf("older generation replaced newer endpoint: %+v", r)
	}
}

func TestTableWithdrawRemovesAllNodeRoutes(t *testing.T) {
	tb := newTestTable()
	tb.Apply(ports.EndpointEvent{Endpoint: ep("svc-a", "i1", "n1", 1, 1)})
	tb.Apply(ports.EndpointEvent{Endpoint: ep("svc-b", "i2", "n1", 1, 2)})
	tb.Apply(ports.EndpointEvent{Endpoint: ep("svc-a", "i3", "n2", 1, 3)})

	tb.Withdraw("n1")

	if r := tb.Pick("svc-b"); r != nil {
		t.Fatalf("withdrawn node still routable: %+v", r)
	}
	if r := tb.Pick("svc-a"); r == nil || r.NodeID != "n2" {
		t.Fatalf("surviving node lost: %+v", r)
	}
}

func TestTableFlapDampingQuarantines(t *testing.T) {
	tb := newTestTable()
	now := time.Now()
	tb.now = func() time.Time { return now }

	// Three transitions inside the window trip the quarantine: up, down, up.
	tb.Apply(ports.EndpointEvent{Endpoint: ep("svc", "i1", "n1", 1, 1)})
	tb.Apply(ports.EndpointEvent{Endpoint: ep("svc", "i1", "n1", 1, 2), Deleted: true})
	tb.Apply(ports.EndpointEvent{Endpoint: ep("svc", "i1", "n1", 2, 3)})

	if r := tb.Pick("svc"); r != nil {
		t.Fatalf("flapping route not quarantined: %+v", r)
	}
	if n := tb.QuarantinedRoutes(); n != 1 {
		t.Fatalf("QuarantinedRoutes = %d, want 1", n)
	}

	// After the first cooldown the route is usable again.
	now = now.Add(flapCooldownMin + time.Second)
	if r := tb.Pick("svc"); r == nil {
		t.Fatal("route still quarantined after cooldown")
	}
}

func TestTableQuarantineSkipsToHealthyReplica(t *testing.T) {
	tb := newTestTable()
	now := time.Now()
	tb.now = func() time.Time { return now }

	tb.Apply(ports.EndpointEvent{Endpoint: ep("svc", "flappy", "n1", 1, 1)})
	tb.Apply(ports.EndpointEvent{Endpoint: ep("svc", "flappy", "n1", 1, 2), Deleted: true})
	tb.Apply(ports.EndpointEvent{Endpoint: ep("svc", "flappy", "n1", 2, 3)})
	tb.Apply(ports.EndpointEvent{Endpoint: ep("svc", "steady", "n2", 1, 4)})

	for range 3 {
		r := tb.Pick("svc")
		if r == nil || r.InstanceID != "steady" {
			t.Fatalf("Pick = %+v, want steady replica only", r)
		}
	}
}
