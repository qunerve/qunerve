package natsadapter

import (
	"context"
	"errors"
	"fmt"

	"github.com/nats-io/nats.go/jetstream"
)

// ErrIncompatibleResource reports that a named stream or KV bucket
// already exists with a configuration that disagrees with what this
// deployment requires — a different subject filter, storage type, or
// replica count. Bootstrap must create an absent resource and accept an
// existing resource only when its type, subjects, storage, and replica
// count match; an incompatible resource must fail startup, and Qunerve
// must never delete, purge, or destructively recreate it.
// CreateOrUpdateStream/CreateOrUpdateKeyValue would silently modify a
// mismatched existing resource in place instead of refusing it —
// exactly what verifyOrCreateStream/verifyOrCreateKeyValue exist to
// prevent: every Provision* method calls one of them, verifying first
// and calling Create, never Update.
var ErrIncompatibleResource = errors.New("natsadapter: existing resource configuration is incompatible")

// verifyOrCreateStream creates cfg's stream if absent, or verifies an
// existing one's subjects/storage/replicas match exactly — refusing with
// ErrIncompatibleResource, never updating it, if they don't.
func verifyOrCreateStream(ctx context.Context, js jetstream.JetStream, cfg jetstream.StreamConfig) error {
	existing, err := js.Stream(ctx, cfg.Name)
	if errors.Is(err, jetstream.ErrStreamNotFound) {
		if _, err := js.CreateStream(ctx, cfg); err != nil {
			return fmt.Errorf("create %s stream: %w", cfg.Name, err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect %s stream: %w", cfg.Name, err)
	}
	info, err := existing.Info(ctx)
	if err != nil {
		return fmt.Errorf("inspect %s stream config: %w", cfg.Name, err)
	}
	if !sameSubjects(info.Config.Subjects, cfg.Subjects) || info.Config.Storage != cfg.Storage || info.Config.Replicas != cfg.Replicas {
		return fmt.Errorf("%w: %s stream exists with subjects=%v storage=%v replicas=%d, want subjects=%v storage=%v replicas=%d",
			ErrIncompatibleResource, cfg.Name, info.Config.Subjects, info.Config.Storage, info.Config.Replicas,
			cfg.Subjects, cfg.Storage, cfg.Replicas)
	}
	return nil
}

// verifyOrCreateKeyValue creates cfg's KV bucket if absent, or verifies
// an existing one's storage/replicas match exactly — a KV bucket has no
// user-facing subject filter of its own to compare; NATS derives its
// backing stream's subjects deterministically from the bucket name —
// refusing with ErrIncompatibleResource, never updating it, if they
// don't.
func verifyOrCreateKeyValue(ctx context.Context, js jetstream.JetStream, cfg jetstream.KeyValueConfig) error {
	existing, err := js.KeyValue(ctx, cfg.Bucket)
	if errors.Is(err, jetstream.ErrBucketNotFound) {
		if _, err := js.CreateKeyValue(ctx, cfg); err != nil {
			return fmt.Errorf("create %s bucket: %w", cfg.Bucket, err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect %s bucket: %w", cfg.Bucket, err)
	}
	status, err := existing.Status(ctx)
	if err != nil {
		return fmt.Errorf("inspect %s bucket config: %w", cfg.Bucket, err)
	}
	existingCfg := status.Config()
	if existingCfg.Storage != cfg.Storage || existingCfg.Replicas != cfg.Replicas {
		return fmt.Errorf("%w: %s bucket exists with storage=%v replicas=%d, want storage=%v replicas=%d",
			ErrIncompatibleResource, cfg.Bucket, existingCfg.Storage, existingCfg.Replicas, cfg.Storage, cfg.Replicas)
	}
	return nil
}

// sameSubjects reports whether a and b name the same set of subjects,
// order-independent.
func sameSubjects(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[string]bool, len(a))
	for _, s := range a {
		seen[s] = true
	}
	for _, s := range b {
		if !seen[s] {
			return false
		}
	}
	return true
}
