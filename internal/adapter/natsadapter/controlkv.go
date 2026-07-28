package natsadapter

import (
	"context"
	"sync"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/qunerve/qunerve/internal/ports"
)

// toControlEntry translates a jetstream.KeyValueEntry into a ports.ControlEntry,
// preserving the nil-marks-batch-boundary convention exactly: a nil entry
// stays a nil *ports.ControlEntry. A put preserves Key/Value/
// Revision with Deleted false; anything else (delete or purge) preserves
// Key/Revision with Deleted true and an empty Value — the same "operation
// != put means removal" collapse the reconciler already performs, not a new
// distinction.
func toControlEntry(e jetstream.KeyValueEntry) *ports.ControlEntry {
	if e == nil {
		return nil
	}
	if e.Operation() == jetstream.KeyValuePut {
		return &ports.ControlEntry{Key: e.Key(), Value: e.Value(), Revision: e.Revision()}
	}
	return &ports.ControlEntry{Key: e.Key(), Revision: e.Revision(), Deleted: true}
}

// controlStore adapts a jetstream.KeyValue handle to ports.ControlStore.
type controlStore struct {
	kv jetstream.KeyValue
}

// NewControlStore wraps an already-opened control bucket (from
// NatsAdapter.OpenControlStore) as a ports.ControlStore, so
// internal/core/control depends only on the port, never on jetstream
// directly.
func NewControlStore(kv jetstream.KeyValue) ports.ControlStore {
	return &controlStore{kv: kv}
}

func (s *controlStore) Get(ctx context.Context, key string) (*ports.ControlEntry, error) {
	entry, err := s.kv.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	return toControlEntry(entry), nil
}

// Put mirrors control.Store.Put's CAS convention: expectedRevision == 0 is
// an unconditional write, anything else requires the key to still be at
// that revision.
func (s *controlStore) Put(ctx context.Context, key string, value []byte, expectedRevision uint64) (uint64, error) {
	if expectedRevision == 0 {
		return s.kv.Put(ctx, key, value)
	}
	return s.kv.Update(ctx, key, value, expectedRevision)
}

func (s *controlStore) Watch(ctx context.Context, keyOrPrefix string) (ports.ControlWatcher, error) {
	w, err := s.kv.Watch(ctx, keyOrPrefix)
	if err != nil {
		return nil, err
	}
	return newControlWatcher(w), nil
}

// controlWatcher adapts a jetstream.KeyWatcher to ports.ControlWatcher by
// translating its update channel through toControlEntry. A dedicated
// translation goroutine is required because the two channels carry
// different element types. It exits on its own explicit done signal, not
// by waiting for the underlying channel to close: jetstream.KeyWatcher's
// own Stop() does not close its Updates() channel promptly enough to rely
// on for goroutine cleanup (confirmed empirically — a version of this type
// that only ranged over the underlying channel measurably leaked one
// goroutine per Watch call under retry, since the real close lags well
// behind Stop returning).
type controlWatcher struct {
	underlying jetstream.KeyWatcher
	updates    chan *ports.ControlEntry
	done       chan struct{}
	stopOnce   sync.Once
}

func newControlWatcher(w jetstream.KeyWatcher) *controlWatcher {
	cw := &controlWatcher{
		underlying: w,
		updates:    make(chan *ports.ControlEntry),
		done:       make(chan struct{}),
	}
	go cw.pump()
	return cw
}

func (w *controlWatcher) pump() {
	defer close(w.updates)
	for {
		select {
		case entry, ok := <-w.underlying.Updates():
			if !ok {
				return
			}
			select {
			case w.updates <- toControlEntry(entry):
			case <-w.done:
				return
			}
		case <-w.done:
			return
		}
	}
}

func (w *controlWatcher) Updates() <-chan *ports.ControlEntry { return w.updates }

// Stop signals the pump goroutine to exit immediately, then stops the
// underlying watcher. stopOnce guards against a double-close of done if
// Stop is ever called more than once on the same watcher.
func (w *controlWatcher) Stop() error {
	w.stopOnce.Do(func() { close(w.done) })
	return w.underlying.Stop()
}

// controlStatusPublisher adapts a jetstream.JetStream client to
// ports.StatusPublisher — the one operation control.StatusReporter needs.
type controlStatusPublisher struct {
	js jetstream.JetStream
}

// NewStatusPublisher wraps the connection's JetStream client (from
// NatsAdapter.JetStream) as a ports.StatusPublisher.
func NewStatusPublisher(js jetstream.JetStream) ports.StatusPublisher {
	return &controlStatusPublisher{js: js}
}

func (p *controlStatusPublisher) Publish(ctx context.Context, subject string, data []byte) error {
	_, err := p.js.Publish(ctx, subject, data)
	return err
}
