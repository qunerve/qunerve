package e2e

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	runtimev1 "github.com/qunerve/qunerve/api/runtime/v1"
	"github.com/qunerve/qunerve/internal/adapter/grpcadapter"
	"github.com/qunerve/qunerve/internal/adapter/ipc"
	"github.com/qunerve/qunerve/internal/adapter/natsadapter"
	"github.com/qunerve/qunerve/internal/core/engine"
	"github.com/qunerve/qunerve/test/natstest"
)

// startSidecar assembles one full sidecar against the given NATS URL and
// returns a gRPC client connected to it over UDS — the application's view.
func startSidecar(t *testing.T, natsURL string) runtimev1.QunerveRuntimeClient {
	t.Helper()

	driver := natsadapter.NewNatsAdapter(natsadapter.Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := driver.Connect(ctx, natsURL); err != nil {
		t.Fatalf("driver connect: %v", err)
	}
	t.Cleanup(func() { driver.Close() })

	dir, err := os.MkdirTemp("/tmp", "qe2e") // macOS sun_path length limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socketPath := filepath.Join(dir, "q.sock")

	srv := ipc.NewSidecarServer(socketPath, grpcadapter.NewGrpcAdapter(engine.NewEngine(driver, driver.StateStore()), nil, nil, ""))
	go srv.Start() //nolint:errcheck // Stop drains it in cleanup
	t.Cleanup(srv.Stop)
	waitForListener(t, socketPath)

	conn, err := grpc.NewClient("unix://"+socketPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("dial sidecar: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	return runtimev1.NewQunerveRuntimeClient(conn)
}

// waitForListener blocks until socketPath accepts a connection. The socket
// file appears at bind, a moment before the listener is ready, so waiting
// for the file alone lets the first RPC meet "connection refused" under load.
func waitForListener(t *testing.T, socketPath string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		conn, err := net.DialTimeout("unix", socketPath, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("sidecar socket never accepted a connection: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// serveEcho registers serviceName on the given sidecar client and answers
// invocations as a simple notification service would: echo payload, report
// method, and fail when asked to.
func serveEcho(t *testing.T, client runtimev1.QunerveRuntimeClient, serviceName string) {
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
			result := &runtimev1.InvocationResult{InvocationId: in.InvocationId}
			if in.Request.Method == "explode" {
				result.Error = "inventory exhausted"
			} else {
				result.Payload = append([]byte("echo:"), in.Request.Payload...)
				result.Metadata = map[string]string{"served-method": in.Request.Method}
			}
			if err := stream.Send(&runtimev1.ServeToSidecar{
				Msg: &runtimev1.ServeToSidecar_Result{Result: result},
			}); err != nil {
				return
			}
		}
	}()

	// Queue-group subscription interest takes a moment to propagate.
	waitForResponder(t, client, serviceName)
}

func waitForResponder(t *testing.T, client runtimev1.QunerveRuntimeClient, serviceName string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, err := client.Invoke(ctx, &runtimev1.InvokeRequest{ServiceName: serviceName, Method: "ping"})
		cancel()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("service %q never became invocable: %v", serviceName, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestSprint2EndToEnd(t *testing.T) {
	natsURL := natstest.Start(t)
	appA := startSidecar(t, natsURL) // Service A's sidecar
	appB := startSidecar(t, natsURL) // Service B's sidecar

	// Service B registers as an invocable service for the whole test — its
	// Serve stream must outlive the individual subtests.
	serveEcho(t, appB, "order-service")

	t.Run("pubsub across sidecars", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		// Service B subscribes through Sidecar B.
		sub, err := appB.Subscribe(ctx, &runtimev1.SubscribeRequest{
			Topic:         "orders.created",
			ConsumerGroup: "inventory-processors",
		})
		if err != nil {
			t.Fatalf("Subscribe: %v", err)
		}

		// Service A publishes through Sidecar A. Retry briefly: consumer
		// creation on B may still be settling.
		var pubRes *runtimev1.PublishResponse
		deadline := time.Now().Add(5 * time.Second)
		for {
			pubRes, err = appA.Publish(ctx, &runtimev1.PublishRequest{
				Topic:    "orders.created",
				Payload:  []byte(`{"order":"TX_90001"}`),
				Metadata: map[string]string{"origin": "order-service"},
			})
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("Publish: %v", err)
			}
			time.Sleep(20 * time.Millisecond)
		}
		if pubRes.MessageId == "" {
			t.Error("publish returned empty message id")
		}

		envelope, err := sub.Recv()
		if err != nil {
			t.Fatalf("Recv envelope: %v", err)
		}
		if string(envelope.Payload) != `{"order":"TX_90001"}` {
			t.Errorf("payload = %s", envelope.Payload)
		}
		if envelope.Topic != "orders.created" {
			t.Errorf("topic = %q", envelope.Topic)
		}
		if envelope.Metadata["origin"] != "order-service" {
			t.Errorf("metadata = %v", envelope.Metadata)
		}
	})

	t.Run("synchronous invoke across sidecars", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		res, err := appA.Invoke(ctx, &runtimev1.InvokeRequest{
			ServiceName: "order-service",
			Method:      "process",
			Payload:     []byte("hello"),
		})
		if err != nil {
			t.Fatalf("Invoke: %v", err)
		}
		if string(res.Payload) != "echo:hello" {
			t.Errorf("payload = %q", res.Payload)
		}
		if res.Metadata["served-method"] != "process" {
			t.Errorf("metadata = %v", res.Metadata)
		}
	})

	t.Run("handler error propagates as Unknown", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := appA.Invoke(ctx, &runtimev1.InvokeRequest{
			ServiceName: "order-service",
			Method:      "explode",
		})
		st, ok := status.FromError(err)
		if !ok || st.Code() != codes.Unknown {
			t.Fatalf("err = %v, want Unknown", err)
		}
		if st.Message() != "inventory exhausted" {
			t.Errorf("message = %q, want raw handler error", st.Message())
		}
	})

	t.Run("unregistered service is Unavailable", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := appA.Invoke(ctx, &runtimev1.InvokeRequest{
			ServiceName: "ghost-service",
			Method:      "any",
		})
		if st, ok := status.FromError(err); !ok || st.Code() != codes.Unavailable {
			t.Fatalf("err = %v, want Unavailable", err)
		}
	})

	t.Run("state across sidecars with CAS", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		// Missing key → NotFound, never an empty value.
		_, err := appA.GetState(ctx, &runtimev1.GetStateRequest{Key: "inventory:widget_abc"})
		if status.Code(err) != codes.NotFound {
			t.Fatalf("GetState(missing) = %v, want NotFound", err)
		}

		// A writes; B reads the same key through its own sidecar.
		setRes, err := appA.SetState(ctx, &runtimev1.SetStateRequest{
			Key:   "inventory:widget_abc",
			Value: []byte(`{"quantity":100}`),
		})
		if err != nil {
			t.Fatalf("SetState: %v", err)
		}

		getRes, err := appB.GetState(ctx, &runtimev1.GetStateRequest{Key: "inventory:widget_abc"})
		if err != nil {
			t.Fatalf("GetState via sidecar B: %v", err)
		}
		if string(getRes.Value) != `{"quantity":100}` || getRes.Version != setRes.Version {
			t.Errorf("GetState = (%s, v%d), want value with version %d", getRes.Value, getRes.Version, setRes.Version)
		}

		// B commits a CAS update; A's retry with the stale version aborts.
		if _, err := appB.SetState(ctx, &runtimev1.SetStateRequest{
			Key:             "inventory:widget_abc",
			Value:           []byte(`{"quantity":98}`),
			ExpectedVersion: getRes.Version,
		}); err != nil {
			t.Fatalf("CAS update: %v", err)
		}
		_, err = appA.SetState(ctx, &runtimev1.SetStateRequest{
			Key:             "inventory:widget_abc",
			Value:           []byte(`{"quantity":97}`),
			ExpectedVersion: getRes.Version,
		})
		if status.Code(err) != codes.Aborted {
			t.Fatalf("stale CAS = %v, want Aborted", err)
		}

		// Idempotent delete.
		if _, err := appA.DeleteState(ctx, &runtimev1.DeleteStateRequest{Key: "inventory:widget_abc"}); err != nil {
			t.Fatalf("DeleteState: %v", err)
		}
		if _, err := appA.DeleteState(ctx, &runtimev1.DeleteStateRequest{Key: "inventory:widget_abc"}); err != nil {
			t.Fatalf("repeat DeleteState: %v", err)
		}
	})

	t.Run("malformed requests are InvalidArgument", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := appA.Publish(ctx, &runtimev1.PublishRequest{Topic: ""}); status.Code(err) != codes.InvalidArgument {
			t.Errorf("empty topic: %v, want InvalidArgument", err)
		}
		if _, err := appA.Invoke(ctx, &runtimev1.InvokeRequest{ServiceName: "Bad.Name"}); status.Code(err) != codes.InvalidArgument {
			t.Errorf("bad service name: %v, want InvalidArgument", err)
		}
	})
}
