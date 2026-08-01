package sidecar

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/adapter/grpcadapter"
	"github.com/qunerve/qunerve/internal/adapter/natsadapter"
	"github.com/qunerve/qunerve/internal/core/engine"
	"github.com/qunerve/qunerve/internal/core/payload"
	"github.com/qunerve/qunerve/internal/ipc"
	qunerve "github.com/qunerve/qunerve/pkg/sdk/go"
	"github.com/qunerve/qunerve/test/clienttest"
	"github.com/qunerve/qunerve/test/natstest"
)

// startSidecar assembles a full sidecar and returns an SDK Client connected
// to it — the exact setup an application uses in sidecar mode.
// runtimeStatus is the harness's stand-in for compose.Runtime as the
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
