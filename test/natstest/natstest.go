package natstest

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/qunerve/qunerve/internal/natsnames"
)

// Start runs a JetStream-enabled server on a random port, provisions the
// QUNERVE_EVENTS stream and the qunerve-state/qunerve-routes buckets (the
// resources internal/adapter/natsadapter.Connect requires to already
// exist, since it only opens them — internal/broker.Bootstrap provisions
// them for real), and returns the server's client URL. The server and its
// store directory are cleaned up with t. The qunerve-control bucket is
// NOT provisioned — use StartWithControlPlane for a server a
// compose.NewRuntime-built runtime can actually start against, since
// control-plane activation is unconditional.
func Start(t *testing.T) string {
	url, _ := StartStoppable(t)
	return url
}

// provisionCoreResources creates the QUNERVE_EVENTS stream and the
// qunerve-state/qunerve-routes buckets with the single-node-friendly
// replication a test server can actually satisfy (R1). It connects with a
// bare nats.go client rather than internal/adapter/natsadapter, since
// this package is imported by natsadapter's own internal tests and
// importing natsadapter back here would be a cycle.
func provisionCoreResources(t *testing.T, url string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	nc, err := nats.Connect(url)
	if err != nil {
		t.Fatalf("natstest: provisioning connect: %v", err)
	}
	defer nc.Close()
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatalf("natstest: jetstream: %v", err)
	}
	if _, err := js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:     natsnames.EventStreamName,
		Subjects: []string{natsnames.EventStreamFilter},
		Storage:  jetstream.FileStorage,
		Replicas: 1,
	}); err != nil {
		t.Fatalf("natstest: provision %s stream: %v", natsnames.EventStreamName, err)
	}
	if _, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:   natsnames.StateBucketName,
		Storage:  jetstream.FileStorage,
		Replicas: 1,
	}); err != nil {
		t.Fatalf("natstest: provision %s bucket: %v", natsnames.StateBucketName, err)
	}
	if _, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:   natsnames.RoutesBucketName,
		Storage:  jetstream.FileStorage,
		Replicas: 1,
	}); err != nil {
		t.Fatalf("natstest: provision %s bucket: %v", natsnames.RoutesBucketName, err)
	}
}

// StartWithControlPlane is Start plus provisioning the qunerve-control
// bucket and status stream with the single-node-friendly replication a
// test server can actually satisfy (R1) — every test that
// builds a runtime through compose.NewRuntime needs this, not plain Start,
// because control-plane activation is unconditional.
func StartWithControlPlane(t *testing.T) string {
	t.Helper()
	url, _ := StartStoppableWithControlPlane(t)
	return url
}

// StartStoppableWithControlPlane is StartStoppable plus provisioning the
// qunerve-control bucket and status stream, for tests that need both a
// broker they can take down mid-test and a runtime built through
// compose.NewRuntime. It connects with a bare nats.go client rather than
// internal/adapter/natsadapter, since this package is imported by
// natsadapter's own internal tests and importing natsadapter back here
// would be a cycle.
func StartStoppableWithControlPlane(t *testing.T) (url string, shutdown func()) {
	t.Helper()
	url, shutdown = StartStoppable(t)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	nc, err := nats.Connect(url)
	if err != nil {
		t.Fatalf("natstest: provisioning connect: %v", err)
	}
	defer nc.Close()
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatalf("natstest: jetstream: %v", err)
	}
	if _, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:   natsnames.ControlBucketName,
		Storage:  jetstream.FileStorage,
		Replicas: 1,
	}); err != nil {
		t.Fatalf("natstest: provision %s bucket: %v", natsnames.ControlBucketName, err)
	}
	if _, err := js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:     natsnames.ControlStatusStreamName,
		Subjects: []string{natsnames.ControlStatusStreamFilter},
		Storage:  jetstream.FileStorage,
		Replicas: 1,
	}); err != nil {
		t.Fatalf("natstest: provision %s stream: %v", natsnames.ControlStatusStreamName, err)
	}
	return url, shutdown
}

// StartStoppable is Start for tests that must take the broker down
// mid-test (e.g., peering partition scenarios). shutdown is idempotent
// and also registered with t.Cleanup. It provisions the same core
// resources Start does.
func StartStoppable(t *testing.T) (url string, shutdown func()) {
	t.Helper()

	opts := &server.Options{
		Host:      "127.0.0.1",
		Port:      -1, // random available port
		JetStream: true,
		StoreDir:  t.TempDir(),
	}
	srv, err := server.NewServer(opts)
	if err != nil {
		t.Fatalf("natstest: create server: %v", err)
	}
	srv.Start()

	var once sync.Once
	shutdown = func() { once.Do(srv.Shutdown) }
	t.Cleanup(shutdown)

	if !srv.ReadyForConnections(10 * time.Second) {
		t.Fatal("natstest: server never became ready")
	}
	url = srv.ClientURL()
	provisionCoreResources(t, url)
	return url, shutdown
}

// StartUnprovisioned is Start without provisioning the QUNERVE_EVENTS
// stream or the qunerve-state/qunerve-routes buckets — for tests that
// specifically exercise the unbootstrapped case (Connect failing before
// bootstrap has run) or that provision those resources themselves via
// ConnectRaw and the natsadapter Provision* methods.
func StartUnprovisioned(t *testing.T) string {
	t.Helper()
	opts := &server.Options{
		Host:      "127.0.0.1",
		Port:      -1,
		JetStream: true,
		StoreDir:  t.TempDir(),
	}
	srv, err := server.NewServer(opts)
	if err != nil {
		t.Fatalf("natstest: create server: %v", err)
	}
	srv.Start()
	t.Cleanup(srv.Shutdown)
	if !srv.ReadyForConnections(10 * time.Second) {
		t.Fatal("natstest: server never became ready")
	}
	return srv.ClientURL()
}
