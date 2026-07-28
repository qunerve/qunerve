package natsadapter

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/qunerve/qunerve/test/natstest"
)

// rawAdapter connects with ConnectRaw against an unprovisioned server —
// the bootstrap-only path, standing in for internal/broker.Bootstrap's
// own connection in these adapter-level tests.
func rawAdapter(t *testing.T, url string) *NatsAdapter {
	t.Helper()
	c := NewNatsAdapter(Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.ConnectRaw(ctx, url); err != nil {
		t.Fatalf("ConnectRaw: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// TestProvisionEventStreamCreatesWhenAbsent proves ProvisionEventStream
// actually creates the stream — not merely that it returns success —
// against a genuinely unprovisioned server.
func TestProvisionEventStreamCreatesWhenAbsent(t *testing.T) {
	url := natstest.StartUnprovisioned(t)
	c := rawAdapter(t, url)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := c.ProvisionEventStream(ctx, ProvisionOptions{Storage: jetstream.FileStorage, Replicas: 1}); err != nil {
		t.Fatalf("ProvisionEventStream() = %v, want success", err)
	}
	if _, err := c.js.Stream(ctx, eventStreamName); err != nil {
		t.Fatalf("stream not actually created: %v", err)
	}
}

// TestProvisionEventStreamRefusesSubjectMismatchWithoutModifying is the
// core regression for the strict verify-or-create contract:
// CreateOrUpdateStream would have silently rewritten a mismatched
// existing stream's subject filter in place; ProvisionEventStream must
// instead refuse with ErrIncompatibleResource and leave the existing
// stream's configuration completely untouched — an incompatible
// resource must fail startup, and Qunerve must never delete, purge, or
// destructively recreate it.
func TestProvisionEventStreamRefusesSubjectMismatchWithoutModifying(t *testing.T) {
	url := natstest.StartUnprovisioned(t)
	c := rawAdapter(t, url)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := c.js.CreateStream(ctx, jetstream.StreamConfig{
		Name:     eventStreamName,
		Subjects: []string{"some.other.subject.>"},
		Storage:  jetstream.FileStorage,
		Replicas: 1,
	}); err != nil {
		t.Fatalf("pre-create stream with different subjects: %v", err)
	}

	err := c.ProvisionEventStream(ctx, ProvisionOptions{Storage: jetstream.FileStorage, Replicas: 1})
	if !errors.Is(err, ErrIncompatibleResource) {
		t.Fatalf("ProvisionEventStream() with mismatched subjects = %v, want ErrIncompatibleResource", err)
	}

	info, infoErr := c.js.Stream(ctx, eventStreamName)
	if infoErr != nil {
		t.Fatalf("stream disappeared: %v", infoErr)
	}
	cfg, cfgErr := info.Info(ctx)
	if cfgErr != nil {
		t.Fatal(cfgErr)
	}
	if len(cfg.Config.Subjects) != 1 || cfg.Config.Subjects[0] != "some.other.subject.>" {
		t.Fatalf("stream subjects = %v, want them left exactly as pre-created (never silently updated)", cfg.Config.Subjects)
	}
}

// TestProvisionEventStreamAcceptsExactMatch proves an existing,
// genuinely matching stream is accepted (idempotent re-provisioning),
// not just that a mismatched one is refused.
func TestProvisionEventStreamAcceptsExactMatch(t *testing.T) {
	url := natstest.StartUnprovisioned(t)
	c := rawAdapter(t, url)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	opts := ProvisionOptions{Storage: jetstream.FileStorage, Replicas: 1}
	if err := c.ProvisionEventStream(ctx, opts); err != nil {
		t.Fatalf("first ProvisionEventStream() = %v, want success", err)
	}
	if err := c.ProvisionEventStream(ctx, opts); err != nil {
		t.Fatalf("second ProvisionEventStream() (exact match) = %v, want success", err)
	}
}

// TestProvisionStateBucketRefusesReplicaMismatch proves the KV-bucket
// verify path also refuses rather than silently updating — a different
// axis (replica count) than the event-stream subject test above, and a
// KV bucket rather than a stream, since ProvisionStateBucket goes through
// verifyOrCreateKeyValue, a separate code path from
// verifyOrCreateStream.
func TestProvisionStateBucketRefusesReplicaMismatch(t *testing.T) {
	url := natstest.StartUnprovisioned(t)
	c := rawAdapter(t, url)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := c.js.CreateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:   stateBucketName,
		Storage:  jetstream.FileStorage,
		Replicas: 1,
	}); err != nil {
		t.Fatalf("pre-create bucket: %v", err)
	}

	// A single-node test server cannot actually satisfy replicas: 3, but
	// the mismatch must be caught by verifyOrCreateKeyValue's own
	// comparison before ever attempting a create/update call that would
	// fail for an unrelated reason (insufficient cluster size).
	err := c.ProvisionStateBucket(ctx, ProvisionOptions{Storage: jetstream.FileStorage, Replicas: 3})
	if !errors.Is(err, ErrIncompatibleResource) {
		t.Fatalf("ProvisionStateBucket() with mismatched replicas = %v, want ErrIncompatibleResource", err)
	}
}
