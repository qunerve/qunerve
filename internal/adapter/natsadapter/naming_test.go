package natsadapter

import (
	"testing"

	"github.com/qunerve/qunerve/internal/natsnames"
)

// TestNamespacePinnedToSpec asserts every broker resource name against its
// literal value: an accidental rename fails here, not in production.
// Pinned against natsnames directly (not this package's local aliases),
// since natsnames is the actual source of truth both natsadapter and
// internal/natsidentity share.
func TestNamespacePinnedToSpec(t *testing.T) {
	pins := map[string]struct{ got, want string }{
		"invoke subject prefix":        {natsnames.InvokeSubjectPrefix, "qunerve.invoke."},
		"event subject prefix":         {natsnames.EventSubjectPrefix, "qunerve.events."},
		"event stream name":            {natsnames.EventStreamName, "QUNERVE_EVENTS"},
		"event stream filter":          {natsnames.EventStreamFilter, "qunerve.events.>"},
		"state bucket":                 {natsnames.StateBucketName, "qunerve-state"},
		"routes bucket":                {natsnames.RoutesBucketName, "qunerve-routes"},
		"control bucket":               {natsnames.ControlBucketName, "qunerve-control"},
		"control status stream":        {natsnames.ControlStatusStreamName, "QUNERVE_CONTROL_STATUS"},
		"control status subject":       {natsnames.ControlStatusSubjectPrefix, "qunerve.control.status."},
		"control status stream filter": {natsnames.ControlStatusStreamFilter, "qunerve.control.status.>"},
	}
	for name, pin := range pins {
		if pin.got != pin.want {
			t.Errorf("%s = %q, want %q", name, pin.got, pin.want)
		}
	}
}

// TestConsumerNameDerivation pins the durable-consumer naming rule:
// qg_<group>_<topic>, sanitized to [a-zA-Z0-9_-].
func TestConsumerNameDerivation(t *testing.T) {
	cases := map[string]struct{ group, topic, want string }{
		"plain":     {"inventory-processors", "orders", "qg_inventory-processors_orders"},
		"dotted":    {"workers", "orders.created", "qg_workers_orders_created"},
		"sanitized": {"a b", "x.y*z", "qg_a_b_x_y_z"},
	}
	for name, c := range cases {
		if got := consumerName(c.group, c.topic); got != c.want {
			t.Errorf("%s: consumerName(%q, %q) = %q, want %q", name, c.group, c.topic, got, c.want)
		}
	}
}
