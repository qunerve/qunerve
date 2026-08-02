package sidecar

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/adapter/grpcadapter"
	"github.com/qunerve/qunerve/internal/adapter/ipc"
	"github.com/qunerve/qunerve/internal/adapter/natsadapter"
	"github.com/qunerve/qunerve/internal/compose/runtime"
	"github.com/qunerve/qunerve/internal/core/engine"
	"github.com/qunerve/qunerve/internal/core/payload"
	"github.com/qunerve/qunerve/internal/infra/tracing"
	"github.com/qunerve/qunerve/internal/natspki"
	"github.com/qunerve/qunerve/internal/project"
	qunerve "github.com/qunerve/qunerve/pkg/sdk/go"
	"github.com/qunerve/qunerve/test/clienttest"
	"github.com/qunerve/qunerve/test/natstest"
)

// startSidecar assembles a full sidecar and returns an SDK Client connected
// to it — the exact setup an application uses in sidecar mode.
// runtimeStatus is the harness's stand-in for runtime.Runtime as the
// adapter's status source.
type runtimeStatus struct{ policy payload.Policy }

func (r runtimeStatus) BrokerConnected() bool         { return true }
func (r runtimeStatus) PayloadLimits() payload.Policy { return r.policy }

func startSidecar(t *testing.T, natsURL string) qunerve.Client {
	t.Helper()

	driver := natsadapter.NewNatsAdapter(natsadapter.Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := driver.Connect(ctx, natsURL); err != nil {
		t.Fatalf("driver connect: %v", err)
	}
	t.Cleanup(func() { driver.Close() })

	dir, err := os.MkdirTemp("/tmp", "qsdk") // macOS sun_path length limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socketPath := filepath.Join(dir, "q.sock")

	// Assembled the way compose assembles a real sidecar: the payload
	// policy resolved from the connected broker, and the size decorator
	// outermost. A harness that skipped either would exercise a runtime no
	// deployment runs.
	policy, err := payload.Resolve(payload.DefaultConfiguredPayloadBytes, driver.MaxPayloadBytes(), 0)
	if err != nil {
		t.Fatalf("resolve payload policy: %v", err)
	}
	driver.WatchCompatibility(policy.MaxMessageBytes())
	core := engine.NewEngine(driver, driver.StateStore(), engine.WithMaxReplyBytes(policy.MaxPayloadBytes))
	sized := payload.WrapEngine(core, policy, driver)

	srv := ipc.NewSidecarServer(socketPath, grpcadapter.NewGrpcAdapter(sized, nil, runtimeStatus{policy}, ""))
	go srv.Start() //nolint:errcheck // Stop drains it in cleanup
	t.Cleanup(srv.Stop)

	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(socketPath); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("sidecar socket never bound")
		}
		time.Sleep(5 * time.Millisecond)
	}

	client, err := NewClient(socketPath, Options{})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

// TestSidecarModeConformance runs the mode-agnostic Client scenario suite
// against the gRPC-over-UDS adapter. Its embedded-mode twin lives in
// pkg/sdk/go/embedded; the two must pass identically.
func TestSidecarModeConformance(t *testing.T) {
	natsURL := natstest.StartWithControlPlane(t)
	clienttest.Run(t, startSidecar(t, natsURL), startSidecar(t, natsURL))
}

// A handler reaches a verified caller through the SDK's own types, with the
// service name the calling application declared on its client.
//
// This is the sidecar-mode twin of
// TestEmbeddedCallerIdentityReachesHandler: the same values must arrive
// across the gRPC surface as arrive in process, since the declaration travels
// as a protobuf field here and as reserved metadata there.
func TestSidecarCallerIdentityReachesHandler(t *testing.T) {
	natsURL := natstest.StartWithControlPlane(t)
	client := startSigningSidecar(t, natsURL, "api", qunerve.Info{Name: "orders"})

	seen := make(chan qunerve.Invocation, 1)
	serveCtx, stopServing := context.WithCancel(context.Background())
	t.Cleanup(stopServing)
	go client.Serve(serveCtx, "inventory-service", func(_ context.Context, inv qunerve.Invocation) ([]byte, error) { //nolint:errcheck // cancelled in cleanup
		// The readiness probes below share this handler; recording only the
		// call under test keeps them out of the channel.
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

// startSigningSidecar assembles a sidecar that signs its outbound calls,
// through the same composition root a deployment uses, and returns an SDK
// client declaring info.
func startSigningSidecar(t *testing.T, natsURL, nodeID string, info qunerve.Info) qunerve.Client {
	t.Helper()

	rt, err := runtime.New(context.Background(), &project.RuntimeConfig{
		NodeID:              nodeID,
		BrokerType:          "nats",
		BrokerURL:           natsURL,
		ConnectionTimeoutMs: 5000,
		Identity:            signingIdentity(t, nodeID),
	}, tracing.Identity{NodeID: nodeID})
	if err != nil {
		t.Fatalf("compose runtime: %v", err)
	}
	t.Cleanup(func() { rt.Close() }) //nolint:errcheck // teardown

	dir, err := os.MkdirTemp("/tmp", "qsdk") // macOS sun_path length limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socketPath := filepath.Join(dir, "q.sock")

	srv := ipc.NewSidecarServer(socketPath, grpcadapter.NewGrpcAdapter(rt.Engine, rt.Tracing, rt, rt.InstanceID))
	go srv.Start() //nolint:errcheck // Stop drains it in cleanup
	t.Cleanup(srv.Stop)

	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(socketPath); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("sidecar socket never bound")
		}
		time.Sleep(5 * time.Millisecond)
	}

	client, err := NewClient(socketPath, Options{Info: info})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { client.Close() })
	return client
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
