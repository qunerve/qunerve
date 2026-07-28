// Distributed control-plane conformance: the real invocation-block
// feature, exercised through both the broker-responder path and the
// peering-server path, proving they surface the identical denial — the
// exact property a decorator-only wrap that only ever saw peering's
// inbound calls would fail to guarantee. Control-plane activation is
// mandatory: every runtime built through compose.NewRuntime opens and
// enforces it, so these tests provision the bucket and write real block.*
// keys rather than injecting a test-only policy.
package e2e

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	runtimev1 "github.com/qunerve/qunerve/api/runtime/v1"
	"github.com/qunerve/qunerve/internal/adapter/natsadapter"
	"github.com/qunerve/qunerve/internal/core/control"
	"github.com/qunerve/qunerve/internal/project"
	"github.com/qunerve/qunerve/test/natstest"
)

// serveDeniedEcho registers serviceName the same way serveEcho does, but
// without serveEcho's own readiness self-probe: a service under test here
// is deliberately denied to every caller, including the callee's own
// outbound gate, so no self-invoke can ever confirm readiness. A bounded
// sleep stands in for the queue-group propagation delay the self-probe
// would otherwise poll for.
func serveDeniedEcho(t *testing.T, client runtimev1.QunerveRuntimeClient, serviceName string) {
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
			result := &runtimev1.InvocationResult{
				InvocationId: in.InvocationId,
				Payload:      append([]byte("echo:"), in.Request.Payload...),
			}
			if err := stream.Send(&runtimev1.ServeToSidecar{
				Msg: &runtimev1.ServeToSidecar_Result{Result: result},
			}); err != nil {
				return
			}
		}
	}()
	time.Sleep(300 * time.Millisecond)
}

// provisionControlBucket is the one-time operator step a real deployment
// runs out of band with a bootstrap credential; the test
// server has no such credential distinction, so any connection can do it.
// It returns the connected adapter so the caller can also seed block.* keys
// through it.
func provisionControlBucket(t *testing.T, natsURL string) *natsadapter.NatsAdapter {
	t.Helper()
	a := natsadapter.NewNatsAdapter(natsadapter.Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := a.Connect(ctx, natsURL); err != nil {
		t.Fatalf("provisioning Connect: %v", err)
	}
	t.Cleanup(func() { a.Close() })
	if err := a.ProvisionControlStore(ctx, natsadapter.ProvisionOptions{Storage: jetstream.FileStorage, Replicas: 1}); err != nil {
		t.Fatalf("ProvisionControlStore: %v", err)
	}
	return a
}

// seedServiceBlock writes a real block.service.<name> denial rule — this
// test never injects a fake policy, since compose.NewRuntime does not
// accept one.
func seedServiceBlock(t *testing.T, a *natsadapter.NatsAdapter, serviceName string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	kv, err := a.OpenControlStore(ctx)
	if err != nil {
		t.Fatalf("OpenControlStore: %v", err)
	}
	data, err := json.Marshal(map[string]bool{"deny": true})
	if err != nil {
		t.Fatal(err)
	}
	env := control.Envelope{
		Version:   1,
		Actor:     "test",
		Reason:    "control_test seed",
		ChangedAt: time.Now(),
		Data:      data,
	}
	if _, err := control.NewStore(natsadapter.NewControlStore(kv)).Put(ctx, "block.service."+serviceName, env, 0); err != nil {
		t.Fatalf("seed block.service.%s: %v", serviceName, err)
	}
}

func TestControlAdmissionDenialIdenticalAcrossBrokerAndPeerPaths(t *testing.T) {
	natsURL := natstest.Start(t)
	admin := provisionControlBucket(t, natsURL)
	seedServiceBlock(t, admin, "blocked-service")

	t.Run("broker-routed", func(t *testing.T) {
		caller := startPeeringSidecarFromConfig(t, &project.RuntimeConfig{
			NodeID: "broker-caller", BrokerType: "nats", BrokerURL: natsURL, ConnectionTimeoutMs: 5000,
		})
		callee := startPeeringSidecarFromConfig(t, &project.RuntimeConfig{
			NodeID: "broker-callee", BrokerType: "nats", BrokerURL: natsURL, ConnectionTimeoutMs: 5000,
		})
		serveDeniedEcho(t, callee.client, "blocked-service")

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := caller.client.Invoke(ctx, &runtimev1.InvokeRequest{
			ServiceName: "blocked-service", Method: "charge",
		})
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("broker-routed denial = %v, want PermissionDenied", err)
		}
	})

	t.Run("peer-routed", func(t *testing.T) {
		caller := startPeeringSidecarFromConfig(t, &project.RuntimeConfig{
			NodeID: "peer-caller", BrokerType: "nats", BrokerURL: natsURL, ConnectionTimeoutMs: 5000,
			Peering: project.ResolvedPeering{
				Enabled: true, ListenAddr: freeAddr(t), DrainDeadlineMs: 5000,
			},
		})
		callee := startPeeringSidecarFromConfig(t, &project.RuntimeConfig{
			NodeID: "peer-callee", BrokerType: "nats", BrokerURL: natsURL, ConnectionTimeoutMs: 5000,
			Peering: project.ResolvedPeering{
				Enabled: true, ListenAddr: freeAddr(t), DrainDeadlineMs: 5000,
			},
		})
		serveDeniedEcho(t, callee.client, "blocked-service")
		waitForRoute(t, caller, "blocked-service")

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := caller.client.Invoke(ctx, &runtimev1.InvokeRequest{
			ServiceName: "blocked-service", Method: "charge",
		})
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("peer-routed denial = %v, want PermissionDenied", err)
		}
	})
}
