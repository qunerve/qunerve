package embedded

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"crypto/tls"
	"crypto/x509"
	"net/url"

	"github.com/qunerve/qunerve/internal/natspki"
	"github.com/qunerve/qunerve/internal/project"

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

// A handler reaches a verified caller through the SDK's own types, with the
// service name the calling application declared.
//
// The runtime is composed from an identity directly rather than from a badge:
// a badge-backed Security source requires a TLS broker, and the badge-to-
// identity link is pinned separately by
// TestFromBadgeKeepsThePeeringIdentityForSigning. Together the two cover the
// chain from badge to handler.
//
// Its sidecar-mode twin lives in pkg/sdk/go/sidecar and asserts the same
// values through the gRPC surface; the two must agree.
func TestEmbeddedCallerIdentityReachesHandler(t *testing.T) {
	natsURL := natstest.StartWithControlPlane(t)

	client, err := newClient(&project.RuntimeConfig{
		NodeID:              "api",
		BrokerType:          "nats",
		BrokerURL:           natsURL,
		ConnectionTimeoutMs: 5000,
		Identity:            signingIdentity(t, "api"),
	}, identity("api", qunerve.Info{Name: "orders"}))
	if err != nil {
		t.Fatalf("newClient: %v", err)
	}
	t.Cleanup(func() { client.Close() })

	seen := make(chan qunerve.Invocation, 1)
	serveCtx, stopServing := context.WithCancel(context.Background())
	t.Cleanup(stopServing)
	go client.Serve(serveCtx, "inventory-service", func(_ context.Context, inv qunerve.Invocation) ([]byte, error) { //nolint:errcheck // cancelled in cleanup
		// waitInvocable's readiness probes share this handler; recording
		// only the call under test keeps them out of the channel.
		if inv.Method == "reserve" {
			seen <- inv
		}
		return []byte("ok"), nil
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	waitInvocable(t, client, "inventory-service")
	if _, _, err := client.Invoke(ctx, "inventory-service", "reserve", []byte("sku"), nil); err != nil {
		t.Fatalf("Invoke: %v", err)
	}

	inv := <-seen
	if !inv.Caller.Verified {
		t.Fatalf("handler saw an unverified caller: %+v", inv.Caller)
	}
	if inv.Caller.NodeID != "api" {
		t.Errorf("caller node = %q, want api", inv.Caller.NodeID)
	}
	if inv.Caller.ServiceName != "orders" {
		t.Errorf("caller service = %q, want the declared orders", inv.Caller.ServiceName)
	}
	if inv.CallerInvocationID == "" {
		t.Error("no caller-assigned invocation ID reached the handler")
	}
}

// signingIdentity issues one node's signing identity, shaped as the security
// domain issues them: identity in a single URI SAN.
func signingIdentity(t *testing.T, node string) *project.ResolvedIdentity {
	t.Helper()
	ca, err := natspki.GenerateCA()
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	uri, err := url.Parse("spiffe://qunerve/" + node)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := ca.IssueLeaf(node, nil, natspki.WithURISAN(uri))
	if err != nil {
		t.Fatalf("IssueLeaf(%s): %v", node, err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.CertPEM) {
		t.Fatal("parse CA certificate")
	}
	return &project.ResolvedIdentity{CA: pool, Certificate: cert}
}

// waitInvocable blocks until service answers: a Serve registration is
// acknowledged locally before its broker subscription is established.
func waitInvocable(t *testing.T, c qunerve.Client, service string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, _, err := c.Invoke(ctx, service, "ping", nil, nil)
		cancel()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s never became invocable: %v", service, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
