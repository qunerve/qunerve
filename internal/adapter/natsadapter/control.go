package natsadapter

import (
	"context"
	"fmt"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/qunerve/qunerve/internal/natsnames"
)

const (
	controlBucketName         = natsnames.ControlBucketName
	controlStatusStreamName   = natsnames.ControlStatusStreamName
	controlStatusStreamFilter = natsnames.ControlStatusStreamFilter
)

// ProvisionOptions configures the durability of the control-plane KV bucket
// and its status/audit stream. There is no default: Storage and Replicas
// must be set explicitly by the caller, so the durability tradeoff stays a
// deliberate, visible choice rather than an unexamined zero value.
type ProvisionOptions struct {
	Storage  jetstream.StorageType
	Replicas int
}

// ProvisionControlStore creates the qunerve-control KV bucket and its
// status/audit stream if absent, or verifies an exact match against an
// existing one — never updating a mismatched existing resource in
// place (see ErrIncompatibleResource). It requires an operator/bootstrap
// credential with stream-management permissions — never a runtime's own
// read/watch-only credential — and is called once per deployment, not
// from runtime startup.
func (n *NatsAdapter) ProvisionControlStore(ctx context.Context, opts ProvisionOptions) error {
	if err := verifyOrCreateKeyValue(ctx, n.js, jetstream.KeyValueConfig{
		Bucket:   controlBucketName,
		Storage:  opts.Storage,
		Replicas: opts.Replicas,
	}); err != nil {
		return fmt.Errorf("provision %s bucket (replicas=%d): %w — does the cluster have enough nodes for this replication factor?", controlBucketName, opts.Replicas, err)
	}
	if err := verifyOrCreateStream(ctx, n.js, jetstream.StreamConfig{
		Name:     controlStatusStreamName,
		Subjects: []string{controlStatusStreamFilter},
		Storage:  opts.Storage,
		Replicas: opts.Replicas,
	}); err != nil {
		return fmt.Errorf("provision %s stream (replicas=%d): %w — does the cluster have enough nodes for this replication factor?", controlStatusStreamName, opts.Replicas, err)
	}
	return nil
}

// OpenControlStore opens the already-provisioned qunerve-control bucket for
// reading and watching only. This is what runtime startup calls: it never
// creates or updates broker topology, so it works with a read/watch-only
// runtime credential — provisioning is ProvisionControlStore's job alone.
func (n *NatsAdapter) OpenControlStore(ctx context.Context) (jetstream.KeyValue, error) {
	kv, err := n.js.KeyValue(ctx, controlBucketName)
	if err != nil {
		return nil, fmt.Errorf("open %s bucket: %w", controlBucketName, err)
	}
	return kv, nil
}

// JetStream exposes the connection's JetStream client so composition can
// build a control.StatusReporter (control.NewStatusReporter) without this
// package needing to import internal/core/control itself — internal/core/control's
// own tests depend on natsadapter for live-broker fixtures, so the reverse
// import here would be a cycle. OpenControlStore already crosses this same
// boundary with jetstream.KeyValue for the same control-plane wiring
// purpose; this is the same precedent extended to the client itself.
func (n *NatsAdapter) JetStream() jetstream.JetStream {
	return n.js
}
