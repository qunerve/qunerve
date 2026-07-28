package ports

import "context"

// ControlEntry is one control-bucket key's current value, decoupled from
// the broker client library's own entry type. The mapping from the
// broker's operation semantics is exact, not approximate:
//   - a put -> Deleted: false, Key/Value/Revision preserved
//   - anything else (a delete or a purge) -> Deleted: true, Key/Revision
//     preserved, Value empty
//
// This mirrors exactly what the control-plane reconciler already does: it
// treats "not a put" as removal, making no distinction between an explicit
// delete and a purge — this type does not introduce a distinction the
// reconciler doesn't already collapse.
type ControlEntry struct {
	Key      string
	Value    []byte
	Revision uint64
	Deleted  bool // true for a tombstone; Value is empty in that case
}

// ControlWatcher streams the current snapshot of a watched key or prefix,
// followed by live deltas. A nil update on the channel marks the boundary
// between the initial snapshot and live deltas — the reconciler's replay
// logic depends on this convention exactly: it accumulates entries into a
// private candidate until the nil marker arrives, only then publishing the
// candidate as the new effective snapshot.
type ControlWatcher interface {
	Updates() <-chan *ControlEntry
	Stop() error
}

// ControlStore is the control bucket's read/write/watch surface. Named
// ControlStore, not a generic KV name, deliberately: this is not a
// general-purpose key-value abstraction sitting next to StateStore — its
// CAS-by-revision Put and its snapshot-then-deltas Watch are specific to
// how the control-plane reconciler needs to consume a bucket, a
// meaningfully different contract from StateStore's simpler Get/Set/Delete.
type ControlStore interface {
	Get(ctx context.Context, key string) (*ControlEntry, error)
	// Put writes value at key. expectedRevision == 0 is an unconditional
	// write; any other value requires the key to still be at that
	// revision, failing the write otherwise (optimistic concurrency).
	Put(ctx context.Context, key string, value []byte, expectedRevision uint64) (uint64, error)
	Watch(ctx context.Context, keyOrPrefix string) (ControlWatcher, error)
}

// StatusPublisher is the one operation the control-plane status reporter
// needs from the broker: publish raw bytes to a subject. Not a general
// messaging port — this is scoped to exactly what status reporting uses,
// nothing broader.
type StatusPublisher interface {
	Publish(ctx context.Context, subject string, data []byte) error
}
