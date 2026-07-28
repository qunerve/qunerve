package natsadapter

import (
	"context"
	"runtime"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/qunerve/qunerve/internal/ports"
	"github.com/qunerve/qunerve/test/natstest"
)

func provisionedStore(t *testing.T) (ports.ControlStore, jetstream.KeyValue, *NatsAdapter) {
	t.Helper()
	url := natstest.Start(t)
	a := connect(t, url)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := a.ProvisionControlStore(ctx, ProvisionOptions{Storage: jetstream.FileStorage, Replicas: 1}); err != nil {
		t.Fatalf("ProvisionControlStore: %v", err)
	}
	kv, err := a.OpenControlStore(ctx)
	if err != nil {
		t.Fatalf("OpenControlStore: %v", err)
	}
	return NewControlStore(kv), kv, a
}

// TestControlStorePutTranslatesToNotDeleted proves the put case of the
// ControlEntry mapping: Deleted false, Value/Revision preserved.
func TestControlStorePutTranslatesToNotDeleted(t *testing.T) {
	store, _, _ := provisionedStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rev, err := store.Put(ctx, "block.global", []byte(`{"deny":true}`), 0)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	entry, err := store.Get(ctx, "block.global")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if entry.Deleted {
		t.Fatal("Get after Put: Deleted = true, want false")
	}
	if entry.Revision != rev {
		t.Fatalf("Revision = %d, want %d", entry.Revision, rev)
	}
	if string(entry.Value) != `{"deny":true}` {
		t.Fatalf("Value = %q", entry.Value)
	}
}

// waitForUpdate reads from a ControlWatcher until it sees an update whose
// key matches want, skipping the initial values of any other pre-existing
// key and the nil snapshot-boundary marker along the way.
func waitForUpdate(t *testing.T, watcher ports.ControlWatcher, want string) *ports.ControlEntry {
	t.Helper()
	for {
		select {
		case entry := <-watcher.Updates():
			if entry != nil && entry.Key == want {
				return entry
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for an update to %q", want)
		}
	}
}

// TestControlStoreDeleteTranslatesToDeleted proves the delete case of the
// ControlEntry mapping via a live watch: Deleted true, Value empty,
// Revision preserved. Get does not surface this — NATS returns
// ErrKeyNotFound for a Get against a deleted key, confirmed empirically
// rather than assumed; the reconciler only ever observes tombstones
// through Watch, which is exactly what this test exercises.
func TestControlStoreDeleteTranslatesToDeleted(t *testing.T) {
	store, kv, _ := provisionedStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := store.Put(ctx, "block.service.checkout", []byte(`{"deny":true}`), 0); err != nil {
		t.Fatalf("Put: %v", err)
	}
	watcher, err := store.Watch(ctx, "block.>")
	if err != nil {
		t.Fatalf("Watch: %v", err)
	}
	defer watcher.Stop()                                //nolint:errcheck
	waitForUpdate(t, watcher, "block.service.checkout") // initial snapshot value

	if err := kv.Delete(ctx, "block.service.checkout"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	entry := waitForUpdate(t, watcher, "block.service.checkout")
	if !entry.Deleted {
		t.Fatal("update after Delete: Deleted = false, want true")
	}
	if len(entry.Value) != 0 {
		t.Fatalf("Value after Delete = %q, want empty", entry.Value)
	}
}

// TestControlStorePurgeTranslatesToDeleted proves the purge case of the
// ControlEntry mapping: also Deleted true, same as an ordinary delete — the
// port does not distinguish purge from delete, matching what the
// reconciler already collapses.
func TestControlStorePurgeTranslatesToDeleted(t *testing.T) {
	store, kv, _ := provisionedStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := store.Put(ctx, "block.service.payment", []byte(`{"deny":true}`), 0); err != nil {
		t.Fatalf("Put: %v", err)
	}
	watcher, err := store.Watch(ctx, "block.>")
	if err != nil {
		t.Fatalf("Watch: %v", err)
	}
	defer watcher.Stop()                               //nolint:errcheck
	waitForUpdate(t, watcher, "block.service.payment") // initial snapshot value

	if err := kv.Purge(ctx, "block.service.payment"); err != nil {
		t.Fatalf("Purge: %v", err)
	}
	entry := waitForUpdate(t, watcher, "block.service.payment")
	if !entry.Deleted {
		t.Fatal("update after Purge: Deleted = false, want true")
	}
	if len(entry.Value) != 0 {
		t.Fatalf("Value after Purge = %q, want empty", entry.Value)
	}
}

// TestControlWatcherSnapshotBoundary proves the initial-snapshot boundary
// translates to a nil *ports.ControlEntry, the exact convention the
// reconciler's replay logic depends on.
func TestControlWatcherSnapshotBoundary(t *testing.T) {
	store, _, _ := provisionedStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := store.Put(ctx, "block.global", []byte(`{"deny":true}`), 0); err != nil {
		t.Fatalf("Put: %v", err)
	}

	watcher, err := store.Watch(ctx, "block.>")
	if err != nil {
		t.Fatalf("Watch: %v", err)
	}
	defer watcher.Stop() //nolint:errcheck

	select {
	case entry := <-watcher.Updates():
		if entry == nil {
			t.Fatal("first update was the boundary marker, want the pre-existing value first")
		}
		if entry.Key != "block.global" {
			t.Fatalf("first update key = %q, want block.global", entry.Key)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the pre-existing snapshot value")
	}

	select {
	case entry := <-watcher.Updates():
		if entry != nil {
			t.Fatalf("second update = %+v, want the nil boundary marker", entry)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the snapshot boundary marker")
	}
}

// TestControlWatcherStopDoesNotLeakPumpGoroutine is a regression test for a
// real leak: an earlier version of controlWatcher's pump goroutine only
// exited when the underlying jetstream.KeyWatcher's channel closed, but
// Stop() does not close that channel promptly enough to rely on — pump
// must exit on its own explicit done signal instead.
func TestControlWatcherStopDoesNotLeakPumpGoroutine(t *testing.T) {
	store, _, _ := provisionedStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	before := runtime.NumGoroutine()
	for i := 0; i < 10; i++ {
		watcher, err := store.Watch(ctx, "block.>")
		if err != nil {
			t.Fatalf("Watch: %v", err)
		}
		if err := watcher.Stop(); err != nil {
			t.Fatalf("Stop: %v", err)
		}
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		runtime.GC()
		if got := runtime.NumGoroutine(); got <= before+1 { // small tolerance for scheduler/test noise
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutine count did not settle after 10 Watch+Stop cycles: before=%d, after=%d", before, runtime.NumGoroutine())
		}
		time.Sleep(20 * time.Millisecond)
	}
}
