package natsadapter

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/qunerve/qunerve/internal/natsnames"
	"github.com/qunerve/qunerve/internal/ports"
)

const stateBucketName = natsnames.StateBucketName

// StateStore implements ports.StateStore on the qunerve-state NATS KV
// bucket. Keys are global within the shared bucket; there is no
// per-service namespacing.
type StateStore struct {
	kv jetstream.KeyValue
}

var _ ports.StateStore = (*StateStore)(nil)

// StateStore returns the KV-backed state store. Only valid after Connect.
func (n *NatsAdapter) StateStore() *StateStore {
	return &StateStore{kv: n.kv}
}

// openStateBucket opens the already-provisioned qunerve-state bucket. It
// never creates or updates it — ProvisionStateBucket, called only from
// the broker bootstrap path, does that.
func openStateBucket(ctx context.Context, js jetstream.JetStream) (jetstream.KeyValue, error) {
	kv, err := js.KeyValue(ctx, stateBucketName)
	if err != nil {
		return nil, fmt.Errorf("open %s bucket: %w — start the managed broker first (`qunerve broker start`)", stateBucketName, err)
	}
	return kv, nil
}

// ProvisionStateBucket creates the qunerve-state bucket if absent, or
// verifies an exact match against an existing one — never updating a
// mismatched existing resource in place. It requires an operator/
// bootstrap credential with stream-management permissions — never a
// runtime's own read/write-only credential — and is called once per
// deployment by internal/broker.Bootstrap, not from ordinary runtime
// startup (Connect/openStateBucket open it instead).
func (n *NatsAdapter) ProvisionStateBucket(ctx context.Context, opts ProvisionOptions) error {
	if err := verifyOrCreateKeyValue(ctx, n.js, jetstream.KeyValueConfig{
		Bucket:   stateBucketName,
		Storage:  opts.Storage,
		Replicas: opts.Replicas,
	}); err != nil {
		return fmt.Errorf("provision %s bucket (replicas=%d): %w", stateBucketName, opts.Replicas, err)
	}
	return nil
}

func (s *StateStore) Get(ctx context.Context, key string) ([]byte, int64, error) {
	entry, err := s.kv.Get(ctx, encodeKey(key))
	if errors.Is(err, jetstream.ErrKeyNotFound) {
		return nil, 0, ports.ErrKeyNotFound
	}
	if err != nil {
		return nil, 0, transportErr("get state", err)
	}
	return entry.Value(), int64(entry.Revision()), nil
}

func (s *StateStore) Set(ctx context.Context, item *ports.StateItem) (int64, error) {
	key := encodeKey(item.Key)

	// ExpectedVersion 0 skips the optimistic lock; otherwise the KV engine
	// natively checks the revision.
	if item.ExpectedVersion == 0 {
		rev, err := s.kv.Put(ctx, key, item.Value)
		if err != nil {
			return 0, transportErr("set state", err)
		}
		return int64(rev), nil
	}

	rev, err := s.kv.Update(ctx, key, item.Value, uint64(item.ExpectedVersion))
	if isWrongSequence(err) {
		return 0, ports.ErrVersionConflict
	}
	if err != nil {
		return 0, transportErr("set state (CAS)", err)
	}
	return int64(rev), nil
}

func (s *StateStore) Delete(ctx context.Context, key string) error {
	// KV delete writes a tombstone; deleting a missing key succeeds, which
	// matches the idempotent-delete contract.
	if err := s.kv.Delete(ctx, encodeKey(key)); err != nil {
		return transportErr("delete state", err)
	}
	return nil
}

// isWrongSequence reports whether err is the KV engine's CAS mismatch —
// either a stale revision on an existing key or an update to a missing key.
func isWrongSequence(err error) bool {
	if err == nil {
		return false
	}
	var apiErr *jetstream.APIError
	if errors.As(err, &apiErr) && apiErr.ErrorCode == jetstream.JSErrCodeStreamWrongLastSequence {
		return true
	}
	return errors.Is(err, jetstream.ErrKeyExists) || errors.Is(err, jetstream.ErrKeyNotFound)
}

// encodeKey maps an unrestricted Qunerve state key onto the NATS KV key
// charset [-/_=.a-zA-Z0-9]. '%' is not in that charset, so '='
// serves as the escape byte: every byte outside [-/_a-zA-Z0-9] — including
// '=' itself and '.' (charset-valid but positionally restricted) — becomes
// "=XX" hex. Escaping the escape byte keeps the mapping injective. Purely an
// internal connector concern: it never surfaces through the API.
func encodeKey(key string) string {
	var b strings.Builder
	b.Grow(len(key))
	for i := 0; i < len(key); i++ {
		c := key[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '-', c == '/', c == '_':
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "=%02X", c)
		}
	}
	return b.String()
}
