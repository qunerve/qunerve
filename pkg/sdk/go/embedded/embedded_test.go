package embedded

import (
	"errors"
	"fmt"
	"testing"

	"github.com/qunerve/qunerve/internal/core/engine"
	"github.com/qunerve/qunerve/internal/ports"
	qunerve "github.com/qunerve/qunerve/pkg/sdk/go"
	"github.com/qunerve/qunerve/test/clienttest"
	"github.com/qunerve/qunerve/test/natstest"
)

// startEmbedded assembles an in-process runtime — the exact setup an
// application uses in embedded mode.
func startEmbedded(t *testing.T, nodeID, natsURL string) qunerve.Client {
	t.Helper()
	client, err := NewClient(natsURL, Options{NodeID: nodeID, Security: Insecure()})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

// TestEmbeddedModeConformance runs the mode-agnostic Client scenario suite
// against the in-process adapter. Its sidecar-mode twin lives in
// pkg/sdk/go/sidecar; the two must pass identically.
func TestEmbeddedModeConformance(t *testing.T) {
	natsURL := natstest.StartWithControlPlane(t)
	clienttest.Run(t, startEmbedded(t, "node-a", natsURL), startEmbedded(t, "node-b", natsURL))
}

// TestErrorMapping pins the sentinel translation: the direct engine→SDK
// mapping must agree, under errors.Is, with what the sidecar path produces
// for the same engine failure.
func TestErrorMapping(t *testing.T) {
	cases := []struct {
		name string
		in   error
		want error
	}{
		{"no responder", fmt.Errorf("request: %w", ports.ErrNoResponder), qunerve.ErrUnavailable},
		{"broker down", fmt.Errorf("publish: %w", ports.ErrBrokerUnavailable), qunerve.ErrUnavailable},
		{"missing key", fmt.Errorf("get: %w", ports.ErrKeyNotFound), qunerve.ErrNotFound},
		{"stale CAS", fmt.Errorf("set: %w", ports.ErrVersionConflict), qunerve.ErrConflict},
		{"bad input", fmt.Errorf("%w: empty topic", engine.ErrInvalidArgument), qunerve.ErrInvalidArgument},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := mapErr(tc.in); !errors.Is(got, tc.want) {
				t.Errorf("mapErr(%v) = %v, want errors.Is(_, %v)", tc.in, got, tc.want)
			}
		})
	}

	t.Run("handler error", func(t *testing.T) {
		got := mapErr(&engine.HandlerError{Message: "boom"})
		var he *qunerve.HandlerError
		if !errors.As(got, &he) || he.Message != "boom" {
			t.Errorf("mapErr(handler) = %v, want *qunerve.HandlerError{boom}", got)
		}
	})

	t.Run("nil passes through", func(t *testing.T) {
		if got := mapErr(nil); got != nil {
			t.Errorf("mapErr(nil) = %v", got)
		}
	})
}

// TestIdentityMapping pins the Info → telemetry identity translation:
// declared fields map onto their semconv slots and a missing instance ID
// is generated.
func TestIdentityMapping(t *testing.T) {
	info := qunerve.Info{
		Name: "inventory-service", Version: "1.4.2",
		InstanceID: "iid-1", Labels: map[string]string{"team": "core"},
	}
	id := identity("n1", info)
	if id.NodeID != "n1" || id.Service != "inventory-service" || id.Version != "1.4.2" ||
		id.InstanceID != "iid-1" || id.Labels["team"] != "core" {
		t.Errorf("identity = %+v", id)
	}

	if got := identity("n1", qunerve.Info{}); got.InstanceID == "" {
		t.Error("empty InstanceID was not generated")
	}
}

// TestOptionsValidation pins the (brokerURL, Options) → resolved
// configuration translation rules.
func TestOptionsValidation(t *testing.T) {
	const url = "nats://localhost:4222"

	t.Run("defaults applied", func(t *testing.T) {
		rc, err := Options{NodeID: "n1", Info: qunerve.Info{InstanceID: qunerve.NewID()}, Security: Insecure()}.resolve(url)
		if err != nil {
			t.Fatalf("resolve: %v", err)
		}
		if rc.BrokerType != "nats" || rc.ConnectionTimeoutMs != 5000 {
			t.Errorf("defaults = (%q, %d), want (nats, 5000)", rc.BrokerType, rc.ConnectionTimeoutMs)
		}
		if rc.BrokerURL != url {
			t.Errorf("url = %q", rc.BrokerURL)
		}
	})

	t.Run("node id defaults to instance prefix", func(t *testing.T) {
		rc, err := Options{Info: qunerve.Info{InstanceID: "0123456789abcdef"}, Security: Insecure()}.resolve(url)
		if err != nil {
			t.Fatalf("resolve: %v", err)
		}
		if rc.NodeID != "embedded-01234567" {
			t.Errorf("node id = %q, want embedded-01234567", rc.NodeID)
		}
	})

	for name, tc := range map[string]struct {
		url  string
		opts Options
	}{
		"missing broker url":        {"", Options{NodeID: "n1", Security: Insecure()}},
		"unsupported broker":        {url, Options{NodeID: "n1", Broker: BrokerOptions{Type: "kafka"}, Security: Insecure()}},
		"tracing no endpoint":       {url, Options{NodeID: "n1", Tracing: TracingOptions{Enabled: true}, Security: Insecure()}},
		"missing security":          {url, Options{NodeID: "n1"}},
		"wrong scheme for Insecure": {"tls://localhost:4222", Options{NodeID: "n1", Security: Insecure()}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := tc.opts.resolve(tc.url); err == nil {
				t.Error("resolve() = nil error, want validation failure")
			}
		})
	}
}
