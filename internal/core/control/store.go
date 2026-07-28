package control

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/qunerve/qunerve/internal/ports"
)

// Store wraps the qunerve-control bucket port (from a natsadapter-backed
// ports.ControlStore): Get, Put with expected-revision compare-and-set, and
// Watch — one watch per key pattern: watching two disjoint prefixes takes
// two calls, not one. This package depends only on ports.ControlStore, never
// on jetstream directly.
type Store struct {
	kv ports.ControlStore
}

func NewStore(kv ports.ControlStore) *Store {
	return &Store{kv: kv}
}

// Get reads the current envelope at key and its revision.
func (s *Store) Get(ctx context.Context, key string) (Envelope, uint64, error) {
	entry, err := s.kv.Get(ctx, key)
	if err != nil {
		return Envelope{}, 0, fmt.Errorf("get %s: %w", key, err)
	}
	var env Envelope
	if err := json.Unmarshal(entry.Value, &env); err != nil {
		return Envelope{}, 0, fmt.Errorf("decode envelope at %s: %w", key, err)
	}
	return env, entry.Revision, nil
}

// Put writes env at key with optimistic concurrency. expectedRevision == 0
// skips the check (an unconditional write); otherwise the write only
// succeeds if key is still at that revision.
func (s *Store) Put(ctx context.Context, key string, env Envelope, expectedRevision uint64) (uint64, error) {
	data, err := json.Marshal(env)
	if err != nil {
		return 0, fmt.Errorf("encode envelope for %s: %w", key, err)
	}
	rev, err := s.kv.Put(ctx, key, data, expectedRevision)
	if err != nil {
		if expectedRevision == 0 {
			return 0, fmt.Errorf("put %s: %w", key, err)
		}
		return 0, fmt.Errorf("put %s (expected revision %d): %w", key, expectedRevision, err)
	}
	return rev, nil
}

// Watch opens one watch on keyOrPrefix, replaying the current snapshot
// before live deltas. Callers needing more than one key pattern (e.g. a
// fleet-wide key and a service-specific one) call Watch once per pattern —
// this method never merges patterns into a single call, since NATS itself
// has no such call to make.
func (s *Store) Watch(ctx context.Context, keyOrPrefix string) (ports.ControlWatcher, error) {
	watcher, err := s.kv.Watch(ctx, keyOrPrefix)
	if err != nil {
		return nil, fmt.Errorf("watch %s: %w", keyOrPrefix, err)
	}
	return watcher, nil
}
