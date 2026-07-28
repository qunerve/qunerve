package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/qunerve/qunerve/internal/adapter/natsadapter"
	"github.com/qunerve/qunerve/internal/natsnames"
	"github.com/qunerve/qunerve/internal/ports"
	"github.com/qunerve/qunerve/test/natstest"
)

// snapshotResolver resolves to a copy of the snapshot itself, so tests can
// assert on exactly what the reconciler currently holds.
type snapshotResolver struct{}

func (snapshotResolver) Resolve(snapshot map[string]Envelope) (any, error) {
	return snapshot, nil
}

// rejectingResolver behaves like snapshotResolver except it rejects any
// snapshot containing a key named in reject — lets a test force a resolver
// failure on demand, at replay or on a specific live delta.
type rejectingResolver struct{ reject map[string]bool }

func (r rejectingResolver) Resolve(snapshot map[string]Envelope) (any, error) {
	for k := range snapshot {
		if r.reject[k] {
			return nil, fmt.Errorf("rejected key %q", k)
		}
	}
	out := make(map[string]Envelope, len(snapshot))
	for k, v := range snapshot {
		out[k] = v
	}
	return out, nil
}

// fakeSink is a StatusSink test double: it records every reported event,
// and — when block is set — makes every Report call wait for it, so a test
// can prove report() itself never blocks regardless of how slow the sink
// actually delivering is.
type fakeSink struct {
	mu     sync.Mutex
	events []StatusEvent
	block  <-chan struct{}
}

func (s *fakeSink) Report(_ context.Context, ev StatusEvent) error {
	if s.block != nil {
		<-s.block
	}
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
	return nil
}

func (s *fakeSink) snapshot() []StatusEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]StatusEvent, len(s.events))
	copy(out, s.events)
	return out
}

// fakeWatcher is a ports.ControlWatcher a test drives by hand: send updates
// on ch, mark the boundary reached by sending a nil entry.
type fakeWatcher struct {
	ch chan *ports.ControlEntry
}

func newFakeWatcher() *fakeWatcher {
	return &fakeWatcher{ch: make(chan *ports.ControlEntry)}
}

func (w *fakeWatcher) Updates() <-chan *ports.ControlEntry { return w.ch }
func (w *fakeWatcher) Stop() error                         { return nil }

func newTestStore(t *testing.T) *Store {
	store, _, _ := newTestStoreWithKV(t)
	return store
}

func newTestStoreWithURL(t *testing.T) (*Store, string) {
	store, _, url := newTestStoreWithKV(t)
	return store, url
}

// newTestStoreWithKV also returns the raw jetstream.KeyValue handle
// underneath Store, for tests that need to bypass Store's own encoding
// (injecting a value that fails to decode, or deleting a key directly) —
// legitimate live-server fixture setup this package's own tests may still
// do, even though production code never reaches past the
// ports.ControlStore seam.
func newTestStoreWithKV(t *testing.T) (*Store, jetstream.KeyValue, string) {
	t.Helper()
	url := natstest.Start(t)
	a := natsadapter.NewNatsAdapter(natsadapter.Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := a.Connect(ctx, url); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { a.Close() })

	if err := a.ProvisionControlStore(ctx, natsadapter.ProvisionOptions{Storage: jetstream.FileStorage, Replicas: 1}); err != nil {
		t.Fatalf("ProvisionControlStore: %v", err)
	}
	kv, err := a.OpenControlStore(ctx)
	if err != nil {
		t.Fatalf("OpenControlStore: %v", err)
	}
	return NewStore(natsadapter.NewControlStore(kv)), kv, url
}

// deleteControlBucket removes the qunerve-control bucket via a separate,
// administrative connection, so an already-open Store's Watch calls start
// failing deterministically — standing in for "the control KV is
// unreachable" without needing a real network partition.
func deleteControlBucket(t *testing.T, url string) {
	t.Helper()
	nc, err := nats.Connect(url)
	if err != nil {
		t.Fatalf("nats.Connect: %v", err)
	}
	defer nc.Close()
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatalf("jetstream.New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := js.DeleteKeyValue(ctx, natsnames.ControlBucketName); err != nil {
		t.Fatalf("DeleteKeyValue: %v", err)
	}
}

func putEnvelope(t *testing.T, store *Store, key string, disabled bool) {
	t.Helper()
	data, err := json.Marshal(struct {
		Disabled bool `json:"disabled"`
	}{Disabled: disabled})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(context.Background(), key, Envelope{Version: 1, Actor: "test", Data: data}, 0); err != nil {
		t.Fatalf("Put(%s): %v", key, err)
	}
}

func waitForCondition(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestReconcilerAppliesSnapshotBeforeStartReturns(t *testing.T) {
	store := newTestStore(t)
	putEnvelope(t, store, "block.global", false)

	r := NewReconciler(store, ">", snapshotResolver{}, RetryConfig{BackoffMs: 10, MaxBackoffMs: 100}, nil, nil, NewRealClock(), nil, nil)
	if err := r.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	if r.Status() != StatusReady {
		t.Fatalf("Status() = %v, want StatusReady", r.Status())
	}
	snap, ok := r.Policy().(map[string]Envelope)
	if !ok {
		t.Fatalf("Policy() = %T, want map[string]Envelope", r.Policy())
	}
	if _, ok := snap["block.global"]; !ok {
		t.Fatal("pre-existing key missing from the snapshot applied before Start returned")
	}
}

// TestReconcilerStartContextDoesNotOwnRunningWatcher proves Start's context
// bounds startup only. Canceling it after Start succeeds must not tear down
// the live watcher and silently drive the reconciler into recovery.
func TestReconcilerStartContextDoesNotOwnRunningWatcher(t *testing.T) {
	store := newTestStore(t)
	ctx, cancel := context.WithCancel(context.Background())

	r := NewReconciler(store, ">", snapshotResolver{}, RetryConfig{BackoffMs: 10, MaxBackoffMs: 100}, nil, nil, NewRealClock(), nil, nil)
	if err := r.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	cancel()
	putEnvelope(t, store, "block.global", true)
	waitForCondition(t, "live update after the completed Start context is canceled", func() bool {
		snapshot, ok := r.Policy().(map[string]Envelope)
		if !ok {
			return false
		}
		_, applied := snapshot["block.global"]
		return applied && r.Status() == StatusReady
	})
}

func TestReconcilerAppliesLiveDeltas(t *testing.T) {
	store := newTestStore(t)

	r := NewReconciler(store, ">", snapshotResolver{}, RetryConfig{BackoffMs: 10, MaxBackoffMs: 100}, nil, nil, NewRealClock(), nil, nil)
	if err := r.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	putEnvelope(t, store, "block.service.checkout", true)
	waitForCondition(t, "live delta applied", func() bool {
		snap, _ := r.Policy().(map[string]Envelope)
		_, ok := snap["block.service.checkout"]
		return ok
	})
}

func TestReconcilerTombstoneMeansNoRule(t *testing.T) {
	store, kv, _ := newTestStoreWithKV(t)
	putEnvelope(t, store, "block.service.payment", true)

	r := NewReconciler(store, ">", snapshotResolver{}, RetryConfig{BackoffMs: 10, MaxBackoffMs: 100}, nil, nil, NewRealClock(), nil, nil)
	if err := r.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	if err := kv.Delete(context.Background(), "block.service.payment"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	waitForCondition(t, "tombstone removes the key", func() bool {
		snap, _ := r.Policy().(map[string]Envelope)
		_, ok := snap["block.service.payment"]
		return !ok
	})
}

func TestReconcilerMalformedValueRetainsLastGood(t *testing.T) {
	store, kv, _ := newTestStoreWithKV(t)
	putEnvelope(t, store, "block.global", true)

	r := NewReconciler(store, ">", snapshotResolver{}, RetryConfig{BackoffMs: 10, MaxBackoffMs: 100}, nil, nil, NewRealClock(), nil, nil)
	if err := r.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	// Bypass Store.Put's own encoding to inject a value that fails to
	// decode as an Envelope at all.
	if _, err := kv.Put(context.Background(), "block.global", []byte("not json")); err != nil {
		t.Fatalf("Put malformed value: %v", err)
	}

	// Give the watch a moment to (fail to) apply it, then confirm the last
	// good value is still exactly what's held — never cleared, never
	// wedged.
	time.Sleep(200 * time.Millisecond)
	snap, ok := r.Policy().(map[string]Envelope)
	if !ok {
		t.Fatalf("Policy() = %T, want map[string]Envelope", r.Policy())
	}
	env, ok := snap["block.global"]
	if !ok {
		t.Fatal("block.global missing after a malformed update; want the last good value retained")
	}
	if env.Actor != "test" {
		t.Fatalf("block.global = %+v, want the last good value (actor=test), not cleared or corrupted", env)
	}
}

func TestReconcilerStartReportsUnreachableWhenWatchKeepsFailing(t *testing.T) {
	store, url := newTestStoreWithURL(t)
	deleteControlBucket(t, url)

	r := NewReconciler(store, ">", snapshotResolver{}, RetryConfig{Limit: 3, BackoffMs: 5, MaxBackoffMs: 20}, nil, nil, NewRealClock(), nil, nil)
	if err := r.Start(context.Background()); err == nil {
		t.Fatal("Start() = nil, want an error once the bucket is gone")
	}
	if r.Status() != StatusUnreachable {
		t.Fatalf("Status() = %v, want StatusUnreachable", r.Status())
	}
}

func TestReconcilerCloseIsIdempotent(t *testing.T) {
	store := newTestStore(t)
	r := NewReconciler(store, ">", snapshotResolver{}, RetryConfig{BackoffMs: 10, MaxBackoffMs: 100}, nil, nil, NewRealClock(), nil, nil)
	if err := r.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("second Close (must be a no-op, not a panic on an already-closed channel): %v", err)
	}
}

// TestReconcilerReplayPublishesOnlyAtBoundary proves a snapshot replay
// (cold start or reconnect) never exposes a partially rebuilt policy to a
// concurrent Decision() call — only the complete candidate, published once
// at the boundary marker. Uses a hand-driven fakeWatcher so the test
// controls exactly when each of two keys arrives, something a real NATS
// watch's timing can't reliably guarantee.
func TestReconcilerReplayPublishesOnlyAtBoundary(t *testing.T) {
	store := newTestStore(t)
	r := NewReconciler(store, ">", snapshotResolver{}, RetryConfig{BackoffMs: 5, MaxBackoffMs: 20}, nil, nil, NewRealClock(), nil, nil)
	// A pre-existing policy, distinct from anything the replay will
	// produce, so "still the old policy" and "the final policy" are never
	// accidentally the same value.
	r.decision.policy = map[string]Envelope{"pre-existing": {Version: 1, Actor: "before-replay"}}

	watcher := newFakeWatcher()
	done := make(chan error, 1)
	go func() { done <- r.awaitFirstSnapshot(context.Background(), watcher) }()

	env1, err := json.Marshal(struct {
		Disabled bool `json:"disabled"`
	}{Disabled: true})
	if err != nil {
		t.Fatal(err)
	}
	watcher.ch <- &ports.ControlEntry{Key: "kill.a", Value: env1, Revision: 1}

	// The first key has been sent, but the boundary hasn't: Decision must
	// still report the pre-replay policy, not one built from a single key.
	time.Sleep(50 * time.Millisecond)
	if policy, _ := r.Decision(); fmt.Sprintf("%v", policy) != fmt.Sprintf("%v", map[string]Envelope{"pre-existing": {Version: 1, Actor: "before-replay"}}) {
		t.Fatalf("Decision() observed a partial policy mid-replay: %+v", policy)
	}

	env2, err := json.Marshal(struct {
		Disabled bool `json:"disabled"`
	}{Disabled: false})
	if err != nil {
		t.Fatal(err)
	}
	watcher.ch <- &ports.ControlEntry{Key: "kill.b", Value: env2, Revision: 1}
	watcher.ch <- nil // boundary marker

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("awaitFirstSnapshot: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("awaitFirstSnapshot did not return after the boundary marker")
	}

	policy, ok := r.Policy().(map[string]Envelope)
	if !ok {
		t.Fatalf("Policy() = %T, want map[string]Envelope", r.Policy())
	}
	if _, ok := policy["pre-existing"]; ok {
		t.Fatal("pre-existing policy still present after a complete replay replaced it")
	}
	if _, ok := policy["kill.a"]; !ok {
		t.Fatal("kill.a missing from the published post-boundary policy")
	}
	if _, ok := policy["kill.b"]; !ok {
		t.Fatal("kill.b missing from the published post-boundary policy")
	}
}

// TestReconcilerReconnectRebuildsFromFreshSnapshot proves the fix for a real
// bug: reconnecting after a fatal watch failure must rebuild the in-memory
// snapshot from Watch's own replay, not merge into the stale one — a key
// removed during the gap produces no tombstone event on resume, so merging
// would leave its old rule enforced forever. Calls the unexported reconnect
// directly (white-box, same package) rather than trying to provoke a real
// fatal failure over the wire: nats.go's ordered-consumer resilience (the
// same reason the connectivity poll exists at all) makes a live watch
// survive a bucket delete/recreate far too reliably to make that a
// deterministic test trigger.
func TestReconcilerReconnectRebuildsFromFreshSnapshot(t *testing.T) {
	store := newTestStore(t)
	putEnvelope(t, store, "kill.fresh", true) // current bucket content

	r := NewReconciler(store, ">", snapshotResolver{}, RetryConfig{BackoffMs: 5, MaxBackoffMs: 20}, nil, nil, NewRealClock(), nil, nil)
	// Simulate exactly the stale in-memory state a fatal watch failure
	// would leave behind: a key no longer present in the bucket.
	r.snapshot["kill.stale"] = Envelope{Version: 1, Actor: "test"}
	r.lastRevision["kill.stale"] = 1

	watcher := r.reconnect()
	if watcher == nil {
		t.Fatal("reconnect() = nil, want a watcher (stopCh was never closed)")
	}
	defer watcher.Stop()

	if _, stale := r.snapshot["kill.stale"]; stale {
		t.Fatal("kill.stale still present after reconnect rebuilt from a fresh snapshot that no longer has it")
	}
	if _, ok := r.snapshot["kill.fresh"]; !ok {
		t.Fatal("kill.fresh missing from the rebuilt snapshot")
	}
	if r.Status() != StatusReady {
		t.Fatalf("Status() = %v, want StatusReady after a successful reconnect", r.Status())
	}
}

// TestReconcilerReconnectResolvesEmptySnapshot proves that reconnecting into
// a bucket with every key gone re-runs Resolve over the (empty) snapshot
// instead of leaving the pre-outage policy in place: an empty replay still
// only ever emits the boundary marker, with no per-key update to trigger
// commit — so commit must run unconditionally at that boundary.
func TestReconcilerReconnectResolvesEmptySnapshot(t *testing.T) {
	store := newTestStore(t) // bucket is empty: nothing was ever Put

	r := NewReconciler(store, ">", snapshotResolver{}, RetryConfig{BackoffMs: 5, MaxBackoffMs: 20}, nil, nil, NewRealClock(), nil, nil)
	r.snapshot["kill.stale"] = Envelope{Version: 1, Actor: "test"}
	r.lastRevision["kill.stale"] = 1
	r.decision.policy = map[string]Envelope{"kill.stale": r.snapshot["kill.stale"]} // stale pre-outage policy

	watcher := r.reconnect()
	if watcher == nil {
		t.Fatal("reconnect() = nil, want a watcher (stopCh was never closed)")
	}
	defer watcher.Stop()

	policy, ok := r.Policy().(map[string]Envelope)
	if !ok {
		t.Fatalf("Policy() = %T, want map[string]Envelope", r.Policy())
	}
	if _, stale := policy["kill.stale"]; stale {
		t.Fatal("stale pre-outage policy still in place after reconnecting into an empty bucket")
	}
	if len(policy) != 0 {
		t.Fatalf("Policy() = %+v, want empty after Resolve ran over an empty snapshot", policy)
	}
}

func TestReconcilerDegradesWhenBrokerGoesAway(t *testing.T) {
	url, shutdown := natstest.StartStoppable(t)
	a := natsadapter.NewNatsAdapter(natsadapter.Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := a.Connect(ctx, url); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer a.Close()
	if err := a.ProvisionControlStore(ctx, natsadapter.ProvisionOptions{Storage: jetstream.FileStorage, Replicas: 1}); err != nil {
		t.Fatalf("ProvisionControlStore: %v", err)
	}
	kv, err := a.OpenControlStore(ctx)
	if err != nil {
		t.Fatalf("OpenControlStore: %v", err)
	}
	store := NewStore(natsadapter.NewControlStore(kv))

	r := NewReconciler(store, ">", snapshotResolver{}, RetryConfig{BackoffMs: 10, MaxBackoffMs: 100}, a.Connected, nil, NewRealClock(), nil, nil)
	if err := r.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()
	if r.Status() != StatusReady {
		t.Fatalf("Status() = %v, want StatusReady before the outage", r.Status())
	}

	shutdown()

	waitForCondition(t, "degraded status after broker loss", func() bool {
		return r.Status() == StatusDegraded
	})
	if r.Freshness().Connected {
		t.Fatal("Freshness().Connected = true immediately after the broker went away")
	}
}

// TestReconcilerColdStartFailsOnMalformedReplayEntry proves a malformed
// replay entry prevents cold-start readiness entirely, rather than
// silently omitting it from the published snapshot.
func TestReconcilerColdStartFailsOnMalformedReplayEntry(t *testing.T) {
	store, kv, _ := newTestStoreWithKV(t)
	if _, err := kv.Put(context.Background(), "block.global", []byte("not json")); err != nil {
		t.Fatalf("Put malformed value: %v", err)
	}

	r := NewReconciler(store, ">", snapshotResolver{}, RetryConfig{Limit: 3, BackoffMs: 5, MaxBackoffMs: 20}, nil, nil, NewRealClock(), nil, nil)
	if err := r.Start(context.Background()); err == nil {
		t.Fatal("Start() = nil, want an error: a malformed replay entry must never publish")
	}
	if r.Status() != StatusUnreachable {
		t.Fatalf("Status() = %v, want StatusUnreachable", r.Status())
	}
	if r.Policy() != nil {
		t.Fatalf("Policy() = %v, want nil: a failed replay must not publish anything", r.Policy())
	}
}

// TestReconcilerColdStartFailsOnResolverRejectedReplay proves the same
// fail-closed rule extends to a candidate that decodes fine but the
// feature's own resolver rejects — not just a malformed envelope.
func TestReconcilerColdStartFailsOnResolverRejectedReplay(t *testing.T) {
	store := newTestStore(t)
	putEnvelope(t, store, "kill.bad", true)

	r := NewReconciler(store, ">", rejectingResolver{reject: map[string]bool{"kill.bad": true}},
		RetryConfig{Limit: 3, BackoffMs: 5, MaxBackoffMs: 20}, nil, nil, NewRealClock(), nil, nil)
	if err := r.Start(context.Background()); err == nil {
		t.Fatal("Start() = nil, want an error: a resolver-rejected replay candidate must never publish")
	}
	if r.Status() != StatusUnreachable {
		t.Fatalf("Status() = %v, want StatusUnreachable", r.Status())
	}
}

// TestReconcilerLiveDeltaResolverRejectionDoesNotPoisonSnapshot proves the
// fix for the transactional-live-delta bug: a resolver-rejected update
// must not leave its bad value sitting in r.snapshot, where it would keep
// failing every later, unrelated delta's own resolve.
func TestReconcilerLiveDeltaResolverRejectionDoesNotPoisonSnapshot(t *testing.T) {
	r := NewReconciler(nil, ">", rejectingResolver{reject: map[string]bool{"kill.bad": true}},
		RetryConfig{}, nil, nil, NewRealClock(), nil, nil)

	env, err := json.Marshal(struct {
		Disabled bool `json:"disabled"`
	}{Disabled: true})
	if err != nil {
		t.Fatal(err)
	}

	r.apply(&ports.ControlEntry{Key: "kill.good1", Value: env, Revision: 1})
	snap, ok := r.Policy().(map[string]Envelope)
	if !ok || len(snap) != 1 {
		t.Fatalf("after first valid delta: Policy() = %v", r.Policy())
	}

	r.apply(&ports.ControlEntry{Key: "kill.bad", Value: env, Revision: 1})
	snap, ok = r.Policy().(map[string]Envelope)
	if !ok || len(snap) != 1 {
		t.Fatalf("after rejected delta: Policy() = %v, want unchanged (still just kill.good1)", r.Policy())
	}
	if _, bad := snap["kill.bad"]; bad {
		t.Fatal("rejected key kill.bad leaked into the published policy")
	}

	// The key proof: an unrelated, valid delta after the rejection must
	// still succeed — it would fail too if kill.bad had lingered in
	// r.snapshot and kept poisoning every subsequent resolve.
	r.apply(&ports.ControlEntry{Key: "kill.good2", Value: env, Revision: 1})
	snap, ok = r.Policy().(map[string]Envelope)
	if !ok {
		t.Fatalf("Policy() = %T, want map[string]Envelope", r.Policy())
	}
	if _, ok := snap["kill.good2"]; !ok {
		t.Fatal("kill.good2 missing: a prior rejected delta poisoned r.snapshot, blocking this unrelated later delta")
	}
	if _, bad := snap["kill.bad"]; bad {
		t.Fatal("kill.bad still poisoning the snapshot after an unrelated valid delta")
	}
}

func TestReconcilerStartIsSingleEntry(t *testing.T) {
	store := newTestStore(t)
	r := NewReconciler(store, ">", snapshotResolver{}, RetryConfig{BackoffMs: 10, MaxBackoffMs: 100}, nil, nil, NewRealClock(), nil, nil)
	if err := r.Start(context.Background()); err != nil {
		t.Fatalf("first Start: %v", err)
	}
	defer r.Close()

	if err := r.Start(context.Background()); !errors.Is(err, ErrAlreadyStarted) {
		t.Fatalf("second Start() = %v, want ErrAlreadyStarted", err)
	}
}

// TestReconcilerStartConcurrentCallsAllowExactlyOneWinner exercises the
// single-entry guard under actual concurrency, not just two sequential
// calls: this is what would have caught two run goroutines both reaching
// defer close(r.doneCh), the historical failure mode a plain (non-atomic)
// started flag permitted.
func TestReconcilerStartConcurrentCallsAllowExactlyOneWinner(t *testing.T) {
	store := newTestStore(t)
	r := NewReconciler(store, ">", snapshotResolver{}, RetryConfig{BackoffMs: 10, MaxBackoffMs: 100}, nil, nil, NewRealClock(), nil, nil)
	defer r.Close()

	const n = 20
	results := make(chan error, n)
	var ready sync.WaitGroup
	ready.Add(n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		go func() {
			ready.Done()
			<-start // release every goroutine together, maximizing overlap
			results <- r.Start(context.Background())
		}()
	}
	ready.Wait()
	close(start)

	successes, alreadyStarted := 0, 0
	for i := 0; i < n; i++ {
		switch err := <-results; {
		case err == nil:
			successes++
		case errors.Is(err, ErrAlreadyStarted):
			alreadyStarted++
		default:
			t.Fatalf("Start() = %v, want nil or ErrAlreadyStarted", err)
		}
	}
	if successes != 1 {
		t.Fatalf("successes = %d, want exactly 1", successes)
	}
	if alreadyStarted != n-1 {
		t.Fatalf("alreadyStarted = %d, want %d", alreadyStarted, n-1)
	}
}

// TestReconcilerDisconnectedAtStableAndClearsOnRecovery proves DisconnectedAt
// is stamped once on the connectivity edge (not moved by repeated poll
// ticks during the same outage) and cleared only by a successful recovery
// replay — distinct from Age, which alone can't tell "unchanged while
// connected" apart from "disconnected."
func TestReconcilerDisconnectedAtStableAndClearsOnRecovery(t *testing.T) {
	store := newTestStore(t)
	var healthy atomic.Bool
	healthy.Store(true)

	r := NewReconciler(store, ">", snapshotResolver{}, RetryConfig{BackoffMs: 10, MaxBackoffMs: 50}, healthy.Load, nil, NewRealClock(), nil, nil)
	if err := r.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	healthy.Store(false)
	waitForCondition(t, "degraded after simulated disconnect", func() bool {
		return r.Status() == StatusDegraded
	})
	first := r.Freshness().DisconnectedAt
	if first.IsZero() {
		t.Fatal("DisconnectedAt still zero after a disconnect edge")
	}

	// Give a few more poll ticks a chance to fire while still
	// disconnected — DisconnectedAt must not move.
	time.Sleep(3 * connectivityPollInterval)
	if got := r.Freshness().DisconnectedAt; !got.Equal(first) {
		t.Fatalf("DisconnectedAt moved during an ongoing outage: %v -> %v", first, got)
	}

	healthy.Store(true)
	// A single recovery can legitimately be followed by another transient
	// watch hiccup under real infrastructure (a genuinely new, brief
	// disconnect edge correctly re-stamps DisconnectedAt and flips
	// Connected false again, then self-heals through the same recover
	// path) — check every field together, every iteration, and assert
	// nothing further afterward: any follow-up check outside this same
	// poll would reopen the identical timing gap. This test drives a real
	// embedded NATS server through deliberately simulated flapping, which
	// can need more than one reconnect cycle under heavy concurrent test
	// load — a longer, local deadline than waitForCondition's shared 5s
	// default, not a correctness allowance.
	deadline := time.Now().Add(20 * time.Second)
	for {
		_, freshness := r.Decision()
		if r.Status() == StatusReady && freshness.Connected && freshness.DisconnectedAt.IsZero() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for ready, connected, and DisconnectedAt cleared after simulated recovery (status=%v, freshness=%+v)",
				r.Status(), freshness)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestReconcilerReportsLifecycleAndAppliedEvents proves the reconciler
// actually reports through a configured StatusSink: starting/ready on
// startup, and a key/revision event for a qualifying live delta.
func TestReconcilerReportsLifecycleAndAppliedEvents(t *testing.T) {
	store := newTestStore(t)
	sink := &fakeSink{}
	r := NewReconciler(store, ">", snapshotResolver{}, RetryConfig{BackoffMs: 10, MaxBackoffMs: 100}, nil, sink, NewRealClock(), nil, nil)
	if err := r.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	waitForCondition(t, "starting and ready events reported", func() bool {
		var sawStarting, sawReady bool
		for _, ev := range sink.snapshot() {
			switch ev.Status {
			case "starting":
				sawStarting = true
			case "ready":
				sawReady = true
			}
		}
		return sawStarting && sawReady
	})

	putEnvelope(t, store, "block.global", true)
	waitForCondition(t, "applied event reported", func() bool {
		for _, ev := range sink.snapshot() {
			if ev.Status == "applied" && ev.Key == "block.global" {
				return true
			}
		}
		return false
	})
}

// TestReconcilerReportNeverBlocksOnSlowSink proves report is genuinely
// asynchronous, not merely bounded by a timeout: a StatusSink whose Report
// call hangs forever must not delay Start or Close.
func TestReconcilerReportNeverBlocksOnSlowSink(t *testing.T) {
	store := newTestStore(t)
	block := make(chan struct{}) // never closed: every Report call hangs
	sink := &fakeSink{block: block}
	r := NewReconciler(store, ">", snapshotResolver{}, RetryConfig{BackoffMs: 10, MaxBackoffMs: 100}, nil, sink, NewRealClock(), nil, nil)

	started := make(chan error, 1)
	go func() { started <- r.Start(context.Background()) }()
	select {
	case err := <-started:
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not return promptly; a wedged StatusSink blocked it")
	}

	closed := make(chan error, 1)
	go func() { closed <- r.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not return promptly; waited on a wedged StatusSink")
	}
}

// TestReconcilerStartupFailureStillReportsStartingAndUnreachable proves the
// report-draining worker runs from the very first watch attempt, not only
// after a successful Start — otherwise a startup failure's starting and
// unreachable events, the case most useful to observe, would never be
// delivered. Also proves Close after a failed Start doesn't hang: doneCh
// was never going to close, since run never launched.
func TestReconcilerStartupFailureStillReportsStartingAndUnreachable(t *testing.T) {
	store, url := newTestStoreWithURL(t)
	deleteControlBucket(t, url)

	sink := &fakeSink{}
	r := NewReconciler(store, ">", snapshotResolver{}, RetryConfig{Limit: 3, BackoffMs: 5, MaxBackoffMs: 20}, nil, sink, NewRealClock(), nil, nil)
	if err := r.Start(context.Background()); err == nil {
		t.Fatal("Start() = nil, want an error once the bucket is gone")
	}

	waitForCondition(t, "starting and unreachable events reported despite startup failure", func() bool {
		var sawStarting, sawUnreachable bool
		for _, ev := range sink.snapshot() {
			switch ev.Status {
			case "starting":
				sawStarting = true
			case "unreachable":
				sawUnreachable = true
			}
		}
		return sawStarting && sawUnreachable
	})

	closed := make(chan error, 1)
	go func() { closed <- r.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close after failed Start: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close hung after a failed Start")
	}
}

// TestReconcilerReportNeverBlocksUnderBackpressure proves a flood of events
// far beyond the report queue's capacity, against a permanently wedged
// sink, still never blocks the reporting caller.
func TestReconcilerReportNeverBlocksUnderBackpressure(t *testing.T) {
	store := newTestStore(t)
	block := make(chan struct{}) // never closed
	sink := &fakeSink{block: block}
	r := NewReconciler(store, ">", snapshotResolver{}, RetryConfig{BackoffMs: 10, MaxBackoffMs: 100}, nil, sink, NewRealClock(), nil, nil)
	if err := r.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	done := make(chan struct{})
	go func() {
		for i := 0; i < statusQueueCapacity*4; i++ {
			r.report(StatusEvent{Status: "applied", Key: fmt.Sprintf("k%d", i)})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("report() blocked under backpressure from a wedged sink")
	}
}

// fakeClock is a settable Clock test double, letting a test control exactly
// what "now" is instead of racing against real timing — covers only the
// timestamp-producing paths (Clock's own scope; see NewReconciler's doc).
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(start time.Time) *fakeClock { return &fakeClock{now: start} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// TestReconcilerClockControlsTimestamps proves DisconnectedAt and Age come
// from the injected Clock, not real time.Now(): a fake clock held fixed at a
// known instant produces exactly that instant, and advancing it moves Age by
// exactly that much, with no real sleep involved in either assertion.
func TestReconcilerClockControlsTimestamps(t *testing.T) {
	store := newTestStore(t)
	clock := newFakeClock(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC))
	var healthy atomic.Bool
	healthy.Store(true)

	r := NewReconciler(store, ">", snapshotResolver{}, RetryConfig{BackoffMs: 10, MaxBackoffMs: 100}, healthy.Load, nil, clock, nil, nil)
	if err := r.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	clock.Advance(5 * time.Second)
	if age := r.Freshness().Age; age != 5*time.Second {
		t.Fatalf("Age = %v, want exactly 5s from the fake clock advance", age)
	}

	healthy.Store(false)
	waitForCondition(t, "degraded after simulated disconnect", func() bool {
		return r.Status() == StatusDegraded
	})
	want := clock.Now()
	if got := r.Freshness().DisconnectedAt; !got.Equal(want) {
		t.Fatalf("DisconnectedAt = %v, want the fake clock's current instant %v", got, want)
	}
}

// markerObserver always returns a StatusEvent carrying a fixed Event value,
// letting a test locate exactly when Observe fired within a fakeSink's
// combined, ordered event log. Unlike FreshnessMonitor, it does not
// deduplicate anything — this is a wiring test, not a monitor test.
type markerObserver struct{}

func (markerObserver) Observe(Freshness) *StatusEvent {
	return &StatusEvent{Event: "freshness_probe"}
}

// TestReconcilerObserverFiresAfterRecoveryLifecycleEvent proves the ordering
// guarantee: reconnect()'s post-recovery Observe call is enqueued after, not
// before, the lifecycle "ready" event setStatus already enqueues — both run
// synchronously on run()'s single goroutine, so the very next event after
// the ready that follows a degraded outage must be this observer's own.
func TestReconcilerObserverFiresAfterRecoveryLifecycleEvent(t *testing.T) {
	store := newTestStore(t)
	sink := &fakeSink{}
	var healthy atomic.Bool
	healthy.Store(true)

	r := NewReconciler(store, ">", snapshotResolver{}, RetryConfig{BackoffMs: 10, MaxBackoffMs: 50}, healthy.Load, sink, NewRealClock(), markerObserver{}, nil)
	if err := r.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	healthy.Store(false)
	waitForCondition(t, "degraded after simulated disconnect", func() bool {
		return r.Status() == StatusDegraded
	})

	// Recovery cannot begin until healthy flips back to true (recover() is
	// only reached from the connected-but-was-degraded branch), so
	// accumulating two or more freshness_probe events while still degraded
	// and still unhealthy proves the poll tick's disconnected branch itself
	// calls observeFreshness on every tick, not just once incidentally at
	// the same moment reconnect() happens to run — reconnect() cannot have
	// started yet at this point.
	waitForCondition(t, "at least two freshness_probe events recorded from the poll's disconnected branch while still degraded", func() bool {
		if healthy.Load() || r.Status() != StatusDegraded {
			return false
		}
		count := 0
		for _, ev := range sink.snapshot() {
			if ev.Event == "freshness_probe" {
				count++
			}
		}
		return count >= 2
	})

	healthy.Store(true)
	waitForCondition(t, "ready again after simulated recovery", func() bool {
		return r.Status() == StatusReady
	})

	// r.Status() flips synchronously in setStatus, but the corresponding
	// StatusEvent reaches the sink asynchronously through report/drainReports
	// — so the recovery ready event, and the freshness_probe enqueued right
	// after it, may not have landed in sink.snapshot() yet the instant
	// r.Status() first reads Ready. Poll for the full ordered pair instead
	// of asserting once immediately after the status-only wait above.
	var events []StatusEvent
	var degradedIdx, readyIdx int
	waitForCondition(t, "ready event and its immediately-following freshness_probe recorded after degraded", func() bool {
		events = sink.snapshot()
		degradedIdx = -1
		for i, ev := range events {
			if ev.Status == "degraded" {
				degradedIdx = i
			}
		}
		if degradedIdx == -1 {
			return false
		}
		readyIdx = -1
		for i := degradedIdx + 1; i < len(events); i++ {
			if events[i].Status == "ready" {
				readyIdx = i
				break
			}
		}
		return readyIdx != -1 && readyIdx+1 < len(events)
	})
	if got := events[readyIdx+1].Event; got != "freshness_probe" {
		t.Fatalf("event immediately after recovery's ready = %+v, want this observer's freshness_probe enqueued right after", events[readyIdx+1])
	}
}

// countingObserver counts every Observe call — used to prove the reconciler
// calls it on each attempt of a blocked reconnect() backoff loop, not just
// once.
type countingObserver struct {
	mu sync.Mutex
	n  int
}

func (o *countingObserver) Observe(Freshness) *StatusEvent {
	o.mu.Lock()
	o.n++
	o.mu.Unlock()
	return nil
}

func (o *countingObserver) count() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.n
}

// TestReconcilerObserverFiresOnEachBlockedReconnectAttempt proves Observe
// fires on every attempt of reconnect()'s backoff loop, not just once — so a
// long, blocked recovery still surfaces freshness, not only lifecycle
// status. reconnect()'s backoff loop intentionally stays on real time (see
// NewReconciler's Clock-scope doc), so this is a real, bounded NATS
// integration test rather than a fake-timer unit test: the control bucket is
// deleted before triggering recovery, so every real store.Watch attempt
// inside the loop fails identically and deterministically. run() is driven
// directly (bypassing Start) so a hand-closed fakeWatcher can trigger the
// fatal-watch-closure path that calls recover/reconnect on demand.
func TestReconcilerObserverFiresOnEachBlockedReconnectAttempt(t *testing.T) {
	store, url := newTestStoreWithURL(t)
	deleteControlBucket(t, url)

	var counter countingObserver
	r := NewReconciler(store, ">", snapshotResolver{}, RetryConfig{BackoffMs: 5, MaxBackoffMs: 20}, nil, nil, NewRealClock(), &counter, nil)

	fw := newFakeWatcher()
	go r.run(fw)
	defer func() {
		close(r.stopCh)
		<-r.doneCh
	}()
	close(fw.ch) // simulates a fatal watch closure, driving run() into recover -> reconnect

	deadline := time.Now().Add(2 * time.Second)
	for {
		if counter.count() >= 3 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("observer was called %d times in reconnect()'s backoff loop, want at least 3", counter.count())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// fakeControlStore is an in-memory ports.ControlStore whose Watch returns a
// pre-configured sequence of fakeWatchers, one per call — letting a test
// drive a full reconciler lifecycle, including a reconnect that opens a
// second watch, entirely without a live NATS server. Get/Put are never
// called by the reconciler itself (verified: it only ever calls Watch), so
// they're unimplemented here.
type fakeControlStore struct {
	mu       sync.Mutex
	watchers []*fakeWatcher
	calls    int
}

func (s *fakeControlStore) Get(context.Context, string) (*ports.ControlEntry, error) {
	panic("not used by Reconciler")
}

func (s *fakeControlStore) Put(context.Context, string, []byte, uint64) (uint64, error) {
	panic("not used by Reconciler")
}

func (s *fakeControlStore) Watch(context.Context, string) (ports.ControlWatcher, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.calls >= len(s.watchers) {
		panic("fakeControlStore: more Watch calls than configured watchers")
	}
	w := s.watchers[s.calls]
	s.calls++
	return w, nil
}

// TestReconcilerFullLifecycleAgainstInMemoryFake drives initial snapshot,
// the boundary marker, a live tombstone, and a reconnect through a
// replacement watch — entirely against fakeControlStore/fakeWatcher, no
// live NATS server involved.
func TestReconcilerFullLifecycleAgainstInMemoryFake(t *testing.T) {
	firstWatch := newFakeWatcher()
	secondWatch := newFakeWatcher()
	fakeStore := &fakeControlStore{watchers: []*fakeWatcher{firstWatch, secondWatch}}
	store := NewStore(fakeStore)

	r := NewReconciler(store, ">", snapshotResolver{}, RetryConfig{BackoffMs: 5, MaxBackoffMs: 20}, nil, nil, NewRealClock(), nil, nil)

	// Initial snapshot: one key, then the boundary marker.
	startErr := make(chan error, 1)
	go func() { startErr <- r.Start(context.Background()) }()

	env, err := json.Marshal(struct {
		Disabled bool `json:"disabled"`
	}{Disabled: true})
	if err != nil {
		t.Fatal(err)
	}
	firstWatch.ch <- &ports.ControlEntry{Key: "block.global", Value: env, Revision: 1}
	firstWatch.ch <- nil // boundary marker

	select {
	case err := <-startErr:
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not return after the initial snapshot boundary")
	}
	defer r.Close()

	snap, ok := r.Policy().(map[string]Envelope)
	if !ok || len(snap) != 1 {
		t.Fatalf("Policy() after initial snapshot = %v, want exactly {block.global: ...}", r.Policy())
	}
	if _, ok := snap["block.global"]; !ok {
		t.Fatal("block.global missing from the initial snapshot")
	}

	// A live tombstone: same watch, a delete for the same key.
	firstWatch.ch <- &ports.ControlEntry{Key: "block.global", Revision: 2, Deleted: true}
	waitForCondition(t, "tombstone removes block.global", func() bool {
		snap, _ := r.Policy().(map[string]Envelope)
		_, ok := snap["block.global"]
		return !ok
	})

	// A fatal watch closure drives run() into recover -> reconnect, which
	// opens a second watch (the fake's second configured watcher) and must
	// rebuild fully from its own initial snapshot before returning to Ready.
	close(firstWatch.ch)
	waitForCondition(t, "degraded after the fatal watch closure", func() bool {
		return r.Status() == StatusDegraded
	})

	secondWatch.ch <- &ports.ControlEntry{Key: "block.service.checkout", Value: env, Revision: 1}
	secondWatch.ch <- nil // boundary marker for the reconnect's own replay

	waitForCondition(t, "ready again after reconnect rebuilds from the second watch", func() bool {
		return r.Status() == StatusReady
	})
	snap, ok = r.Policy().(map[string]Envelope)
	if !ok || len(snap) != 1 {
		t.Fatalf("Policy() after reconnect = %v, want exactly {block.service.checkout: ...}", r.Policy())
	}
	if _, ok := snap["block.service.checkout"]; !ok {
		t.Fatal("block.service.checkout missing from the post-reconnect snapshot")
	}
	if _, stale := snap["block.global"]; stale {
		t.Fatal("block.global (deleted before the reconnect) resurfaced after reconnect rebuilt the snapshot")
	}
}
