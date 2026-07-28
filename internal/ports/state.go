package ports

import (
	"context"
	"errors"
)

// ErrKeyNotFound signals a GetState on a missing key.
var ErrKeyNotFound = errors.New("state key not found")

// ErrVersionConflict signals a SetState CAS failure.
var ErrVersionConflict = errors.New("state version conflict")

// StateItem is a key-value pair with its optimistic-concurrency version.
type StateItem struct {
	Key             string
	Value           []byte
	ExpectedVersion int64
}

// StateStore abstracts local caches, remote fast key-value stores, or
// distributed storage instances.
type StateStore interface {
	// Get retrieves a key's associated value and version metadata.
	// Returns ErrKeyNotFound for missing keys (mapped to gRPC NotFound).
	Get(ctx context.Context, key string) ([]byte, int64, error)

	// Set commits a key-value pair, respecting version-level conflict policies.
	// Returns the new revision on success and ErrVersionConflict on a CAS
	// failure (mapped to gRPC Aborted).
	Set(ctx context.Context, item *StateItem) (int64, error)

	// Delete evicts a key from the state database. Deleting a missing key is a no-op.
	Delete(ctx context.Context, key string) error
}
