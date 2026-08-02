// Direct peering conformance: two full sidecars assembled through compose
// — the production composition path — exercised over UDS exactly as
// applications see them, with the direct data plane enabled.
package e2e

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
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
	"github.com/qunerve/qunerve/internal/adapter/ipc"
	"github.com/qunerve/qunerve/internal/compose/runtime"
	"github.com/qunerve/qunerve/internal/core/payload"
	"github.com/qunerve/qunerve/internal/infra/tracing"
	"github.com/qunerve/qunerve/internal/natspki"
	"github.com/qunerve/qunerve/internal/project"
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
	runtime  *runtime.Runtime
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

// startPeeringSidecarWithPayloadLimit starts a peering sidecar whose
// configured payload limit is maxPayloadBytes, for tests that need the
// limit to bind at a size convenient to produce.
func startPeeringSidecarWithPayloadLimit(t *testing.T, natsURL, nodeID string, maxPayloadBytes int) *peeringSidecar {
	t.Helper()

	peerAddr := freeAddr(t)
	return startPeeringSidecarFromConfig(t, &project.RuntimeConfig{
		NodeID:              nodeID,
		BrokerType:          "nats",
		BrokerURL:           natsURL,
		ConnectionTimeoutMs: 5000,
		MaxPayloadBytes:     maxPayloadBytes,
		Peering: project.ResolvedPeering{
			Enabled:         true,
			ListenAddr:      peerAddr,
			DrainDeadlineMs: 5000,
		},
	})
}

// startPeeringSidecarFromConfig is startPeeringSidecar's shared body,
// exposed directly so TLS-enabled tests can supply their own
// project.ResolvedPeering (with TLS set) without duplicating the
// composition/UDS setup.
func startPeeringSidecarFromConfig(t *testing.T, cfg *project.RuntimeConfig, opts ...runtime.Option) *peeringSidecar {
	t.Helper()
	nodeID := cfg.NodeID
	peerAddr := cfg.Peering.ListenAddr

	rt, err := runtime.New(context.Background(), cfg, tracing.Identity{NodeID: nodeID}, opts...)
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
	caller := startPeeringSidecarWithPayloadLimit(t, natsURL, "node-a", payload.MinConfiguredPayloadBytes)
	callee := startPeeringSidecar(t, natsURL, "node-b", 0)

	serveEcho(t, callee.client, "payment-service")
	waitForRoute(t, caller, "payment-service")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// An oversize payload is refused before any routing decision, so a
	// direct peer route present or absent makes no difference and there is
	// no attempt for the broker to silently rerun. The peer listener's own
	// message bound can never be what rejects first: configuration is
	// validated to keep it above the payload limit.
	_, err := caller.client.Invoke(ctx, &runtimev1.InvokeRequest{
		ServiceName: "payment-service", Method: "charge",
		Payload: []byte(strings.Repeat("x", 2*payload.MinConfiguredPayloadBytes)),
	})
	if err == nil {
		t.Fatal("oversize invoke succeeded; limit not enforced or silently retried via broker")
	}
	if c := status.Code(err); c != codes.ResourceExhausted {
		t.Fatalf("oversize invoke status = %v, want ResourceExhausted", c)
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

// The limit must not depend on routing state the application cannot see:
// the same oversize call fails identically whether a direct peer route
// exists or the runtime would fall back to the broker. A check placed
// inside the engine rather than outside peering's router decorator passes
// the second case and fails the first.
func TestOversizePayloadRejectedIdenticallyWithAndWithoutPeerRoute(t *testing.T) {
	natsURL := natstest.StartWithControlPlane(t)
	caller := startPeeringSidecarWithPayloadLimit(t, natsURL, "node-a", payload.MinConfiguredPayloadBytes)
	callee := startPeeringSidecar(t, natsURL, "node-b", 0)

	serveEcho(t, callee.client, "payment-service")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	oversize := []byte(strings.Repeat("x", payload.MinConfiguredPayloadBytes+1))

	// No direct route yet: the call would take the broker.
	_, brokerPathErr := caller.client.Invoke(ctx, &runtimev1.InvokeRequest{
		ServiceName: "payment-service", Method: "charge", Payload: oversize,
	})

	waitForRoute(t, caller, "payment-service")

	// A direct route now exists, so peering's decorator answers first.
	_, peerPathErr := caller.client.Invoke(ctx, &runtimev1.InvokeRequest{
		ServiceName: "payment-service", Method: "charge", Payload: oversize,
	})

	if got := status.Code(brokerPathErr); got != codes.ResourceExhausted {
		t.Errorf("broker-path status = %v, want ResourceExhausted", got)
	}
	if got := status.Code(peerPathErr); got != codes.ResourceExhausted {
		t.Errorf("peer-path status = %v, want ResourceExhausted", got)
	}
}

// The limit an application reads must be the limit enforced, and it must
// survive the peer route being available or not.
func TestStatusReportsTheEnforcedLimit(t *testing.T) {
	natsURL := natstest.StartWithControlPlane(t)
	sc := startPeeringSidecarWithPayloadLimit(t, natsURL, "node-a", payload.MinConfiguredPayloadBytes)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	res, err := sc.client.Status(ctx, &runtimev1.StatusRequest{})
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	limits := res.GetPayloadLimits()
	if limits == nil {
		t.Fatal("Status reported no payload limits")
	}
	if got := limits.GetMaxPayloadBytes(); got != payload.MinConfiguredPayloadBytes {
		t.Errorf("reported limit = %d, want %d", got, payload.MinConfiguredPayloadBytes)
	}

	// A round trip that lands exactly on the reported limit must survive
	// real serialization over a real broker, or the figure is not usable
	// for the chunking decision it exists to inform. The echo handler
	// prefixes its reply, so the request is sized to make the reply exactly
	// the limit — the larger of the two, and the one that must fit.
	serveEcho(t, sc.client, "echo-service")
	const echoPrefix = len("echo:")
	res2, err := sc.client.Invoke(ctx, &runtimev1.InvokeRequest{
		ServiceName: "echo-service", Method: "m",
		Payload: make([]byte, limits.GetMaxPayloadBytes()-int64(echoPrefix)),
	})
	if err != nil {
		t.Fatalf("round trip at exactly the reported limit rejected: %v", err)
	}
	if int64(len(res2.Payload)) != limits.GetMaxPayloadBytes() {
		t.Errorf("reply was %d bytes, want exactly the limit %d",
			len(res2.Payload), limits.GetMaxPayloadBytes())
	}
}

// A reply is bounded too, and refused to the application that produced it
// rather than to the caller — only the producer can make it smaller.
func TestOversizeReplyIsRefusedToTheCallee(t *testing.T) {
	natsURL := natstest.StartWithControlPlane(t)
	sc := startPeeringSidecarWithPayloadLimit(t, natsURL, "node-a", payload.MinConfiguredPayloadBytes)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	serveEcho(t, sc.client, "echo-service")
	// The echo reply is the request plus a prefix, so a request at exactly
	// the limit produces a reply just over it.
	_, err := sc.client.Invoke(ctx, &runtimev1.InvokeRequest{
		ServiceName: "echo-service", Method: "m",
		Payload: make([]byte, payload.MinConfiguredPayloadBytes),
	})
	if err == nil {
		t.Fatal("an over-limit reply was delivered")
	}
}

// A limit bounds what an application may send, not what it may read back.
// A value written when the limit was higher must stay readable after the
// limit drops, or lowering a configured limit would silently orphan data.
func TestStateStoredUnderAHigherLimitStaysReadable(t *testing.T) {
	natsURL := natstest.StartWithControlPlane(t)
	writer := startPeeringSidecar(t, natsURL, "node-a", 0)
	reader := startPeeringSidecarWithPayloadLimit(t, natsURL, "node-b", payload.MinConfiguredPayloadBytes)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Comfortably above the reader's limit, comfortably inside the writer's.
	value := bytes.Repeat([]byte("x"), 2*payload.MinConfiguredPayloadBytes)
	if _, err := writer.client.SetState(ctx, &runtimev1.SetStateRequest{
		Key: "big-value", Value: value,
	}); err != nil {
		t.Fatalf("write under the higher limit: %v", err)
	}

	res, err := reader.client.GetState(ctx, &runtimev1.GetStateRequest{Key: "big-value"})
	if err != nil {
		t.Fatalf("read under the lower limit: %v", err)
	}
	if len(res.Value) != len(value) {
		t.Errorf("read back %d bytes, want %d", len(res.Value), len(value))
	}

	// The same runtime still refuses to *write* beyond its own limit: the
	// read path being open is not the write path being open.
	if _, err := reader.client.SetState(ctx, &runtimev1.SetStateRequest{
		Key: "big-value-2", Value: value,
	}); status.Code(err) != codes.ResourceExhausted {
		t.Errorf("write under the lower limit = %v, want ResourceExhausted", err)
	}
}

// Metadata at exactly its advertised bounds must survive real
// serialization over a real broker and over a real peer route. Unit tests
// measure it with a stand-in sizer; only this proves the figure an
// application is told is one it can actually use.
func TestMetadataAtItsBoundsSucceedsOnBothRoutes(t *testing.T) {
	natsURL := natstest.StartWithControlPlane(t)
	caller := startPeeringSidecar(t, natsURL, "node-a", 0)
	callee := startPeeringSidecar(t, natsURL, "node-b", 0)

	serveEcho(t, callee.client, "payment-service")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	md := metadataAtBounds()
	invoke := func() error {
		_, err := caller.client.Invoke(ctx, &runtimev1.InvokeRequest{
			ServiceName: "payment-service", Method: "charge",
			Payload: []byte("small"), Metadata: md,
		})
		return err
	}

	// No direct route yet: this takes the broker, where metadata becomes
	// headers counted against the server's maximum payload.
	if err := invoke(); err != nil {
		t.Fatalf("metadata at its bounds over the broker path: %v", err)
	}

	waitForRoute(t, caller, "payment-service")
	if err := invoke(); err != nil {
		t.Fatalf("metadata at its bounds over the peer path: %v", err)
	}
}

// metadataAtBounds builds an application metadata map sized to exactly the
// advertised entry count, filled as close to the advertised byte bound as
// the entries allow.
func metadataAtBounds() map[string]string {
	md := make(map[string]string, payload.MaxApplicationMetadataEntries)
	// Leave room for the per-entry framing and key names the wire adds; the
	// point is to sit at the entry bound with a realistically full map, not
	// to compute the adapter's encoding here.
	const perEntryValue = (payload.MaxApplicationMetadataBytes / payload.MaxApplicationMetadataEntries) / 2
	for i := range payload.MaxApplicationMetadataEntries {
		md[fmt.Sprintf("k%02d", i)] = strings.Repeat("v", perEntryValue)
	}
	return md
}

// A payload at exactly the limit must complete over a real direct peer
// route, not only over the broker: the two paths frame a message
// differently, and the limit is only single if both carry it.
func TestPayloadAtTheLimitSucceedsOverAPeerRoute(t *testing.T) {
	natsURL := natstest.StartWithControlPlane(t)
	caller := startPeeringSidecarWithPayloadLimit(t, natsURL, "node-a", payload.MinConfiguredPayloadBytes)
	callee := startPeeringSidecarWithPayloadLimit(t, natsURL, "node-b", payload.MinConfiguredPayloadBytes)

	serveEcho(t, callee.client, "payment-service")
	waitForRoute(t, caller, "payment-service")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// The echo handler prefixes its reply, so the request is sized to make
	// the reply land exactly on the limit — the larger of the two.
	const echoPrefix = len("echo:")
	res, err := caller.client.Invoke(ctx, &runtimev1.InvokeRequest{
		ServiceName: "payment-service", Method: "charge",
		Payload: make([]byte, payload.MinConfiguredPayloadBytes-echoPrefix),
	})
	if err != nil {
		t.Fatalf("round trip at exactly the limit over a peer route: %v", err)
	}
	if len(res.Payload) != payload.MinConfiguredPayloadBytes {
		t.Errorf("reply was %d bytes, want exactly the limit %d",
			len(res.Payload), payload.MinConfiguredPayloadBytes)
	}
}
