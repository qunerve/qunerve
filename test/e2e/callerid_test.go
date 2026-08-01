package e2e

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/url"
	"testing"
	"time"

	runtimev1 "github.com/qunerve/qunerve/api/runtime/v1"
	"github.com/qunerve/qunerve/internal/natspki"
	"github.com/qunerve/qunerve/internal/project"
	"github.com/qunerve/qunerve/test/natstest"
)

// identityFor issues one sidecar's signing identity from ca, in memory — the
// project.ResolvedIdentity a badge's peering certificate resolves to.
func identityFor(t *testing.T, ca *natspki.CA, name string) *project.ResolvedIdentity {
	t.Helper()

	uri, err := url.Parse("spiffe://qunerve/" + name)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := ca.IssueLeaf(name, nil, natspki.WithURISAN(uri))
	if err != nil {
		t.Fatalf("issue leaf for %s: %v", name, err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair for %s: %v", name, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.CertPEM) {
		t.Fatal("parse CA certificate")
	}
	return &project.ResolvedIdentity{CA: pool, Certificate: cert}
}

// serveReportingCaller registers serviceName and answers every invocation by
// reporting the caller the runtime established, so a test observes what
// actually reached application code.
func serveReportingCaller(t *testing.T, client runtimev1.QunerveRuntimeClient, serviceName string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	stream, err := client.Serve(ctx)
	if err != nil {
		t.Fatalf("open Serve stream: %v", err)
	}
	if err := stream.Send(&runtimev1.ServeToSidecar{
		Msg: &runtimev1.ServeToSidecar_Registration{
			Registration: &runtimev1.Registration{ServiceName: serviceName},
		},
	}); err != nil {
		t.Fatalf("send registration: %v", err)
	}

	go func() {
		for {
			in, err := stream.Recv()
			if err != nil {
				return
			}
			meta := map[string]string{"verified": "false"}
			if c := in.Caller; c != nil && c.Verified {
				meta = map[string]string{
					"verified":     "true",
					"caller-node":  c.NodeId,
					"caller-svc":   c.ServiceName,
					"caller-inv":   in.CallerInvocationId,
					"reserved-out": reservedLeak(in.Request.Metadata),
				}
			}
			if err := stream.Send(&runtimev1.ServeToSidecar{
				Msg: &runtimev1.ServeToSidecar_Result{Result: &runtimev1.InvocationResult{
					InvocationId: in.InvocationId,
					Payload:      append([]byte("echo:"), in.Request.Payload...),
					Metadata:     meta,
				}},
			}); err != nil {
				return
			}
		}
	}()
}

// reservedLeak names any runtime-reserved metadata key that reached the
// application, or "none".
func reservedLeak(md map[string]string) string {
	for k := range md {
		if len(k) >= 8 && (k[:8] == "qunerve-" || k[:8] == "QUNERVE-") {
			return k
		}
	}
	return "none"
}

// waitInvocable blocks until service answers over the broker. A Serve
// registration is acknowledged locally before its broker subscription is
// established, so a caller that invokes immediately can arrive first.
func waitInvocable(t *testing.T, client runtimev1.QunerveRuntimeClient, service string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, err := client.Invoke(ctx, &runtimev1.InvokeRequest{
			ServiceName: service, Method: "ping", Payload: []byte("ping"),
		})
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

// Caller identity, end to end through fully composed sidecars.
//
// The cases share one broker and one authority. Each fully composed sidecar
// costs a process-wide set of sockets, goroutines, and broker subscriptions,
// and standing up an independent broker per case loaded the machine enough to
// destabilize unrelated timing-sensitive tests elsewhere in the suite. The
// cases are independent regardless: each uses its own service name.
func TestCallerIdentity(t *testing.T) {
	natsURL := natstest.StartWithControlPlane(t)
	ca, err := natspki.GenerateCA()
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	// node-a and node-b peer directly with each other; node-c reaches
	// node-b only through the broker. node-strict admits no unasserted
	// caller, and stranger holds no identity so it signs nothing.
	callerAddr, calleeAddr := freeAddr(t), freeAddr(t)
	caller := startPeeringSidecarFromConfig(t, &project.RuntimeConfig{
		NodeID: "node-a", BrokerType: "nats", BrokerURL: natsURL, ConnectionTimeoutMs: 5000,
		Identity: identityFor(t, ca, "node-a"),
		Peering: project.ResolvedPeering{
			Enabled: true, ListenAddr: callerAddr, DrainDeadlineMs: 5000,
			TLS: writePeeringIdentity(t, ca, "node-a"),
		},
	})
	callee := startPeeringSidecarFromConfig(t, &project.RuntimeConfig{
		NodeID: "node-b", BrokerType: "nats", BrokerURL: natsURL, ConnectionTimeoutMs: 5000,
		Identity: identityFor(t, ca, "node-b"),
		Peering: project.ResolvedPeering{
			Enabled: true, ListenAddr: calleeAddr, DrainDeadlineMs: 5000,
			TLS: writePeeringIdentity(t, ca, "node-b"),
		},
	})
	brokerOnly := startPeeringSidecarFromConfig(t, &project.RuntimeConfig{
		NodeID: "node-c", BrokerType: "nats", BrokerURL: natsURL, ConnectionTimeoutMs: 5000,
		Identity: identityFor(t, ca, "node-c"),
	})

	serveReportingCaller(t, callee.client, "payment-service")
	waitInvocable(t, brokerOnly.client, "payment-service")
	waitForRoute(t, caller, "payment-service")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// A handler learns who called it over both routes, with the same shape
	// for the same logical call — the point of signing outside the router.
	// A broker-only sidecar signs too: identity is resolved from the domain,
	// not from the peering block.
	t.Run("verified caller over both routes", func(t *testing.T) {
		direct, err := caller.client.Invoke(ctx, &runtimev1.InvokeRequest{
			ServiceName: "payment-service", Method: "charge", Payload: []byte("tx1"),
			CallerService: "orders",
		})
		if err != nil {
			t.Fatalf("direct Invoke: %v", err)
		}
		assertVerifiedCaller(t, "direct", direct.Metadata)
		if got := direct.Metadata["caller-node"]; got != "node-a" {
			t.Errorf("direct route: caller node = %q, want node-a", got)
		}

		broker, err := brokerOnly.client.Invoke(ctx, &runtimev1.InvokeRequest{
			ServiceName: "payment-service", Method: "charge", Payload: []byte("tx1"),
			CallerService: "orders",
		})
		if err != nil {
			t.Fatalf("broker Invoke: %v", err)
		}
		assertVerifiedCaller(t, "broker", broker.Metadata)
		if got := broker.Metadata["caller-node"]; got != "node-c" {
			t.Errorf("broker route: caller node = %q, want node-c", got)
		}
	})

	// In required mode a caller that sends no assertion is refused before it
	// reaches an application.
	t.Run("required mode refuses an unasserted caller", func(t *testing.T) {
		strict := startPeeringSidecarFromConfig(t, &project.RuntimeConfig{
			NodeID: "node-strict", BrokerType: "nats", BrokerURL: natsURL, ConnectionTimeoutMs: 5000,
			Identity:              identityFor(t, ca, "node-strict"),
			RequireCallerIdentity: true,
		})
		stranger := startPeeringSidecarFromConfig(t, &project.RuntimeConfig{
			NodeID: "stranger", BrokerType: "nats", BrokerURL: natsURL, ConnectionTimeoutMs: 5000,
		})

		serveReportingCaller(t, strict.client, "inventory-service")
		// Waited on through a client that does sign, so the refusal below
		// cannot be an unregistered service failing for the wrong reason.
		waitInvocable(t, strict.client, "inventory-service")

		if _, err := stranger.client.Invoke(ctx, &runtimev1.InvokeRequest{
			ServiceName: "inventory-service", Method: "reserve", Payload: []byte("sku"),
		}); err == nil {
			t.Fatal("required mode admitted a caller that sent no assertion")
		}
	})
}

func assertVerifiedCaller(t *testing.T, route string, md map[string]string) {
	t.Helper()
	if md["verified"] != "true" {
		t.Fatalf("%s route: handler saw an unverified caller (%v)", route, md)
	}
	if md["caller-svc"] != "orders" {
		t.Errorf("%s route: caller service = %q, want orders", route, md["caller-svc"])
	}
	if md["caller-inv"] == "" {
		t.Errorf("%s route: no caller-assigned invocation ID reached the handler", route)
	}
	if md["reserved-out"] != "none" {
		t.Errorf("%s route: reserved metadata %q reached the application", route, md["reserved-out"])
	}
}
