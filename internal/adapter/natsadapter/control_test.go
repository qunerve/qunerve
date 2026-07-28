package natsadapter

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/qunerve/qunerve/test/natstest"
)

func TestOpenControlStoreRequiresPriorProvisioning(t *testing.T) {
	url := natstest.Start(t)
	a := connect(t, url)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := a.OpenControlStore(ctx); err == nil {
		t.Fatal("OpenControlStore() = nil error, want a failure against an unprovisioned bucket")
	}
}

func TestProvisionThenOpenControlStoreRoundTrip(t *testing.T) {
	url := natstest.Start(t)
	a := connect(t, url)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// A single test server cannot satisfy replication factor R3 — R1 here
	// is what a single-node deployment can actually offer.
	if err := a.ProvisionControlStore(ctx, ProvisionOptions{Storage: jetstream.FileStorage, Replicas: 1}); err != nil {
		t.Fatalf("ProvisionControlStore: %v", err)
	}

	kv, err := a.OpenControlStore(ctx)
	if err != nil {
		t.Fatalf("OpenControlStore after provisioning: %v", err)
	}

	rev, err := kv.Put(ctx, "block.global", []byte(`{"deny":true}`))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	entry, err := kv.Get(ctx, "block.global")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if entry.Revision() != rev {
		t.Fatalf("Get revision = %d, want %d", entry.Revision(), rev)
	}
	if string(entry.Value()) != `{"deny":true}` {
		t.Fatalf("Get value = %q", entry.Value())
	}
}

func TestProvisionControlStoreIsIdempotent(t *testing.T) {
	url := natstest.Start(t)
	a := connect(t, url)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	opts := ProvisionOptions{Storage: jetstream.FileStorage, Replicas: 1}
	if err := a.ProvisionControlStore(ctx, opts); err != nil {
		t.Fatalf("first ProvisionControlStore: %v", err)
	}
	if err := a.ProvisionControlStore(ctx, opts); err != nil {
		t.Fatalf("second ProvisionControlStore (should be safe to repeat): %v", err)
	}
}

func TestProvisionControlStoreRejectsUnsatisfiableReplication(t *testing.T) {
	url := natstest.Start(t)
	a := connect(t, url)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	err := a.ProvisionControlStore(ctx, ProvisionOptions{Storage: jetstream.FileStorage, Replicas: 3})
	if err == nil {
		t.Fatal("ProvisionControlStore(replicas=3) against a single node = nil, want an error")
	}
	if !strings.Contains(err.Error(), "enough nodes") {
		t.Fatalf("error %q does not explain the likely cause", err)
	}
}
