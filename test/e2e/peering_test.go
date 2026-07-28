// Direct peering conformance: two full sidecars assembled through compose
// — the production composition path — exercised over UDS exactly as
// applications see them, with the direct data plane enabled.
package e2e

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	runtimev1 "github.com/qunerve/qunerve/api/runtime/v1"
	"github.com/qunerve/qunerve/internal/adapter/grpcadapter"
	"github.com/qunerve/qunerve/internal/compose"
	"github.com/qunerve/qunerve/internal/ipc"
	"github.com/qunerve/qunerve/internal/natspki"
	"github.com/qunerve/qunerve/internal/project"
	"github.com/qunerve/qunerve/internal/tracing"
	"github.com/qunerve/qunerve/test/natstest"
)

// writePeeringIdentity issues a leaf certificate (SPIFFE-shaped URI SAN)
// from ca, entirely in memory — the project.ResolvedPeeringTLS a badge's
// peering certificate resolves to.
func writePeeringIdentity(t *testing.T, ca *natspki.CA, name string) *project.ResolvedPeeringTLS {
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
	return &project.ResolvedPeeringTLS{CA: pool, Certificate: cert}
}

// freeAddr reserves an ephemeral TCP port and returns 127.0.0.1:port.
func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// peeringSidecar is one composed runtime with peering enabled, plus the
// application's UDS client view of it.
type peeringSidecar struct {
	client   runtimev1.QunerveRuntimeClient
	runtime  *compose.Runtime
	peerAddr string
}

func startPeeringSidecar(t *testing.T, natsURL, nodeID string, maxMessageBytes int) *peeringSidecar {
	t.Helper()

	peerAddr := freeAddr(t)
	cfg := &project.RuntimeConfig{
		NodeID:              nodeID,
		BrokerType:          "nats",
		BrokerURL:           natsURL,
		ConnectionTimeoutMs: 5000,
		Peering: project.ResolvedPeering{
			Enabled:         true,
			ListenAddr:      peerAddr,
			DrainDeadlineMs: 5000,
			MaxMessageBytes: maxMessageBytes,
		},
	}
	return startPeeringSidecarFromConfig(t, cfg)
}

// startPeeringSidecarFromConfig is startPeeringSidecar's shared body,
// exposed directly so TLS-enabled tests can supply their own
// project.ResolvedPeering (with TLS set) without duplicating the
// composition/UDS setup.
func startPeeringSidecarFromConfig(t *testing.T, cfg *project.RuntimeConfig, opts ...compose.Option) *peeringSidecar {
	t.Helper()
	nodeID := cfg.NodeID
	peerAddr := cfg.Peering.ListenAddr

	rt, err := compose.NewRuntime(context.Background(), cfg, tracing.Identity{NodeID: nodeID}, opts...)
	if err != nil {
		t.Fatalf("compose runtime %s: %v", nodeID, err)
	}
	t.Cleanup(func() { rt.Close() }) //nolint:errcheck

	dir, err := os.MkdirTemp("/tmp", "qp2p") // macOS sun_path length limit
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

	conn, err := grpc.NewClient("unix://"+socketPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("dial sidecar: %v", err)
	}
	t.Cleanup(func() { conn.Close() })

	return &peeringSidecar{
		client:   runtimev1.NewQunerveRuntimeClient(conn),
		runtime:  rt,
		peerAddr: peerAddr,
	}
}

// waitForRoute blocks until the sidecar's route table has a usable direct
// route for serviceName (registry announce → KV → watch → apply).
func waitForRoute(t *testing.T, sc *peeringSidecar, serviceName string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !sc.runtime.Peering().HasRoute(serviceName) {
		if time.Now().After(deadline) {
			t.Fatalf("direct route for %q never appeared", serviceName)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestPeeringDirectInvokeSurvivesBrokerOutage(t *testing.T) {
	natsURL, stopBroker := natstest.StartStoppableWithControlPlane(t)
	caller := startPeeringSidecar(t, natsURL, "node-a", 0)
	callee := startPeeringSidecar(t, natsURL, "node-b", 0)

	serveEcho(t, callee.client, "payment-service")
	waitForRoute(t, caller, "payment-service")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Direct path, broker up: response semantics identical to broker routing.
	res, err := caller.client.Invoke(ctx, &runtimev1.InvokeRequest{
		ServiceName: "payment-service", Method: "charge", Payload: []byte("tx1"),
	})
	if err != nil {
		t.Fatalf("direct Invoke: %v", err)
	}
	if string(res.Payload) != "echo:tx1" || res.Metadata["served-method"] != "charge" {
		t.Fatalf("direct reply = %q / %v", res.Payload, res.Metadata)
	}

	// Handler errors cross the peer wire with broker-path taxonomy.
	_, err = caller.client.Invoke(ctx, &runtimev1.InvokeRequest{
		ServiceName: "payment-service", Method: "explode",
	})
	if status.Code(err) != codes.Unknown || !strings.Contains(status.Convert(err).Message(), "inventory exhausted") {
		t.Fatalf("handler error over peer wire = %v", err)
	}

	// The availability win: established sessions keep serving with the
	// broker down.
	stopBroker()
	res, err = caller.client.Invoke(ctx, &runtimev1.InvokeRequest{
		ServiceName: "payment-service", Method: "charge", Payload: []byte("tx2"),
	})
	if err != nil {
		t.Fatalf("direct Invoke with broker down: %v", err)
	}
	if string(res.Payload) != "echo:tx2" {
		t.Fatalf("reply with broker down = %q", res.Payload)
	}
}

func TestPeeringWithdrawRemovesRouteAndFallsBack(t *testing.T) {
	natsURL := natstest.StartWithControlPlane(t)
	caller := startPeeringSidecar(t, natsURL, "node-a", 0)
	callee := startPeeringSidecar(t, natsURL, "node-b", 0)
	brokerOnly := startSidecar(t, natsURL) // replica reachable only via broker

	serveEcho(t, callee.client, "order-service")
	serveEcho(t, brokerOnly, "order-service")
	waitForRoute(t, caller, "order-service")

	// The callee drains: withdraw + registry retraction must remove the
	// caller's direct route — no new streams.
	if err := callee.runtime.Drain(); err != nil {
		t.Fatalf("Drain: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for caller.runtime.Peering().HasRoute("order-service") {
		if time.Now().After(deadline) {
			t.Fatal("withdrawn route still in caller's table")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// New calls fall back to broker subject routing and land on the
	// surviving broker-only replica.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := caller.client.Invoke(ctx, &runtimev1.InvokeRequest{
		ServiceName: "order-service", Method: "process", Payload: []byte("after-drain"),
	})
	if err != nil {
		t.Fatalf("Invoke after withdraw: %v", err)
	}
	if string(res.Payload) != "echo:after-drain" {
		t.Fatalf("fallback reply = %q", res.Payload)
	}
}

func TestPeeringPortServesOnlyPeeringAPI(t *testing.T) {
	// The trust-boundary conformance check: the app-facing SDK surface
	// must not exist on the network port.
	natsURL := natstest.StartWithControlPlane(t)
	sc := startPeeringSidecar(t, natsURL, "node-a", 0)

	conn, err := grpc.NewClient(sc.peerAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err = runtimev1.NewQunerveRuntimeClient(conn).Invoke(ctx, &runtimev1.InvokeRequest{
		ServiceName: "any", Method: "m",
	})
	if status.Code(err) != codes.Unimplemented {
		t.Fatalf("SDK Invoke on peering port = %v, want Unimplemented", err)
	}
	if _, err := runtimev1.NewQunerveRuntimeClient(conn).GetState(ctx, &runtimev1.GetStateRequest{Key: "k"}); status.Code(err) != codes.Unimplemented {
		t.Fatalf("SDK GetState on peering port = %v, want Unimplemented", err)
	}
}

func TestPeeringMessageLimitRejectsWithoutFallbackRerun(t *testing.T) {
	natsURL := natstest.StartWithControlPlane(t)
	caller := startPeeringSidecar(t, natsURL, "node-a", 0)
	callee := startPeeringSidecar(t, natsURL, "node-b", 1024) // 1 KiB peer limit

	serveEcho(t, callee.client, "payment-service")
	waitForRoute(t, caller, "payment-service")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// An oversize payload is rejected by the peer listener's limit after
	// the attempt started — the commit rule forbids a silent broker retry,
	// so the caller sees the failure.
	_, err := caller.client.Invoke(ctx, &runtimev1.InvokeRequest{
		ServiceName: "payment-service", Method: "charge",
		Payload: []byte(strings.Repeat("x", 64<<10)),
	})
	if err == nil {
		t.Fatal("oversize invoke succeeded; limit not enforced or silently retried via broker")
	}
	if c := status.Code(err); c != codes.Unavailable && c != codes.ResourceExhausted {
		t.Fatalf("oversize invoke status = %v, want Unavailable or ResourceExhausted", c)
	}

	// Within the limit, the same route still works.
	res, err := caller.client.Invoke(ctx, &runtimev1.InvokeRequest{
		ServiceName: "payment-service", Method: "charge", Payload: []byte("small"),
	})
	if err != nil {
		t.Fatalf("small invoke after rejection: %v", err)
	}
	if string(res.Payload) != "echo:small" {
		t.Fatalf("reply = %q", res.Payload)
	}
}

func TestPeeringDisabledIsPureBrokerRouting(t *testing.T) {
	// Compatibility: with peering off, behavior is exactly today's broker
	// path and no peering listener exists.
	natsURL := natstest.StartWithControlPlane(t)
	appA := startSidecar(t, natsURL)
	appB := startSidecar(t, natsURL)
	serveEcho(t, appB, "order-service")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := appA.Invoke(ctx, &runtimev1.InvokeRequest{
		ServiceName: "order-service", Method: "process", Payload: []byte("hi"),
	})
	if err != nil || string(res.Payload) != "echo:hi" {
		t.Fatalf("broker-only invoke = %q, %v", res.Payload, err)
	}
}

func TestPeeringDirectInvokeWithMTLS(t *testing.T) {
	// Two fully composed sidecars, each with its own peering identity
	// signed by the same peering CA, communicating over mutual-TLS-required
	// peering — not the raw transport test in internal/peering, but the
	// real composition path applications see.
	natsURL := natstest.StartWithControlPlane(t)
	ca, err := natspki.GenerateCA()
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	callerAddr := freeAddr(t)
	caller := startPeeringSidecarFromConfig(t, &project.RuntimeConfig{
		NodeID: "node-a", BrokerType: "nats", BrokerURL: natsURL, ConnectionTimeoutMs: 5000,
		Peering: project.ResolvedPeering{
			Enabled: true, ListenAddr: callerAddr, DrainDeadlineMs: 5000,
			TLS: writePeeringIdentity(t, ca, "node-a"),
		},
	})

	calleeAddr := freeAddr(t)
	callee := startPeeringSidecarFromConfig(t, &project.RuntimeConfig{
		NodeID: "node-b", BrokerType: "nats", BrokerURL: natsURL, ConnectionTimeoutMs: 5000,
		Peering: project.ResolvedPeering{
			Enabled: true, ListenAddr: calleeAddr, DrainDeadlineMs: 5000,
			TLS: writePeeringIdentity(t, ca, "node-b"),
		},
	})

	serveEcho(t, callee.client, "payment-service")
	waitForRoute(t, caller, "payment-service")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := caller.client.Invoke(ctx, &runtimev1.InvokeRequest{
		ServiceName: "payment-service", Method: "charge", Payload: []byte("tx1"),
	})
	if err != nil {
		t.Fatalf("direct Invoke over mTLS: %v", err)
	}
	if string(res.Payload) != "echo:tx1" {
		t.Fatalf("reply = %q", res.Payload)
	}
}

func TestPeeringPortRequiresMTLSWhenConfigured(t *testing.T) {
	// Complements TestPeeringPortServesOnlyPeeringAPI (the plaintext-mode
	// trust boundary): once peering.tls is set, an unverified plaintext
	// dial must fail at the transport level — the TLS handshake never
	// completes — not reach the RPC layer as Unimplemented.
	natsURL := natstest.StartWithControlPlane(t)
	ca, err := natspki.GenerateCA()
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	peerAddr := freeAddr(t)
	startPeeringSidecarFromConfig(t, &project.RuntimeConfig{
		NodeID: "node-a", BrokerType: "nats", BrokerURL: natsURL, ConnectionTimeoutMs: 5000,
		Peering: project.ResolvedPeering{
			Enabled: true, ListenAddr: peerAddr, DrainDeadlineMs: 5000,
			TLS: writePeeringIdentity(t, ca, "node-a"),
		},
	})

	conn, err := grpc.NewClient(peerAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err = runtimev1.NewQunerveRuntimeClient(conn).Invoke(ctx, &runtimev1.InvokeRequest{
		ServiceName: "any", Method: "m",
	})
	if err == nil {
		t.Fatal("plaintext dial succeeded against an mTLS-required peering port, want error")
	}
	if status.Code(err) == codes.Unimplemented {
		t.Fatal("got RPC-level Unimplemented, want a transport-level failure (TLS handshake never completed)")
	}
}
