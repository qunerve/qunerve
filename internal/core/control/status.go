package control

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/qunerve/qunerve/internal/natsnames"
	"github.com/qunerve/qunerve/internal/ports"
)

// StatusEvent is one entry on the control-plane's status/audit stream — an
// append-only observation, never authority. InstanceID is a boot/incarnation
// identifier distinct from NodeID, so a restarted runtime's events are
// distinguishable from the process it replaced.
type StatusEvent struct {
	NodeID     string    `json:"node_id"`
	InstanceID string    `json:"instance_id"`
	Status     string    `json:"status"`
	Event      string    `json:"event,omitempty"`
	Key        string    `json:"key,omitempty"`
	Revision   uint64    `json:"revision,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	At         time.Time `json:"at"`
}

// StatusSink is the reporting boundary Reconciler depends on — a narrow
// interface, not the concrete StatusReporter, so tests can supply a fake
// sink without a real broker.
type StatusSink interface {
	Report(ctx context.Context, ev StatusEvent) error
}

// StatusReporter publishes applied-revision and health events onto the
// status/audit stream — this is what backs `qunerve ctl status`. Publishing
// is one-way and best-effort: a failed publish must never block or fail
// the admission decision it's reporting on.
type StatusReporter struct {
	publisher  ports.StatusPublisher
	subject    string
	nodeID     string
	instanceID string
}

func NewStatusReporter(publisher ports.StatusPublisher, nodeID, instanceID string) *StatusReporter {
	return &StatusReporter{
		publisher:  publisher,
		subject:    natsnames.ControlStatusSubjectPrefix + nodeID,
		nodeID:     nodeID,
		instanceID: instanceID,
	}
}

// Report publishes ev, stamping NodeID, InstanceID, and At.
func (r *StatusReporter) Report(ctx context.Context, ev StatusEvent) error {
	ev.NodeID = r.nodeID
	ev.InstanceID = r.instanceID
	ev.At = time.Now()
	data, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("encode status event: %w", err)
	}
	if err := r.publisher.Publish(ctx, r.subject, data); err != nil {
		return fmt.Errorf("publish status event: %w", err)
	}
	return nil
}

var _ StatusSink = (*StatusReporter)(nil)
