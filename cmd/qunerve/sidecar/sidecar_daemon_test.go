package sidecar

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/adapter/grpcadapter"
	"github.com/qunerve/qunerve/internal/adapter/ipc"
	"github.com/qunerve/qunerve/internal/compose"
	iproject "github.com/qunerve/qunerve/internal/project"
	"github.com/qunerve/qunerve/internal/tracing"
	"github.com/qunerve/qunerve/test/natstest"
)

// TestCmdSidecarStartConnectsToRealBroker is the real, end-to-end proof
// that a sidecar's declaration resolves all the way through to a working,
// connected runtime — the same assembly runSidecarDaemon performs
// (compose.NewRuntime → ipc.NewSidecarServer), driven directly here rather
// than through runSidecarDaemon's blocking signal handler, which has no
// clean way to stop from within the same test process.
func TestCmdSidecarStartConnectsToRealBroker(t *testing.T) {
	natsURL := natstest.StartWithControlPlane(t)
	dir := t.TempDir()
	// macOS sun_path length limit: t.TempDir()'s path, combined with a
	// long test name, can exceed it — the socket itself lives under a
	// short /tmp prefix instead, matching test/e2e/peering_test.go's own
	// workaround for the same limit.
	sockDir, err := os.MkdirTemp("/tmp", "qsidecar")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "api.sock")
	qunerveYAML := "version: 1\nname: example\nauth: none\nbroker:\n  client_url: " + natsURL + "\n"
	if err := os.WriteFile(filepath.Join(dir, "qunerve.yaml"), []byte(qunerveYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "sidecars"), 0o700); err != nil {
		t.Fatal(err)
	}
	body := "node:\n  id: api\n  ipc_socket_path: " + sockPath + "\n"
	if err := os.WriteFile(filepath.Join(dir, "sidecars", "api.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	resolved, err := iproject.Load(dir, iproject.SidecarScope("api"), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	sidecarCfg, err := iproject.LoadSidecarConfig(dir, "api")
	if err != nil {
		t.Fatalf("LoadSidecarConfig: %v", err)
	}
	rc, err := iproject.BuildRuntimeConfig(resolved, sidecarCfg, time.Now())
	if err != nil {
		t.Fatalf("BuildRuntimeConfig: %v", err)
	}

	rt, err := compose.NewRuntime(context.Background(), rc, tracing.Identity{NodeID: rc.NodeID})
	if err != nil {
		t.Fatalf("compose.NewRuntime: %v", err)
	}
	defer rt.Close()

	srv := ipc.NewSidecarServer(rc.IPCSocketPath, grpcadapter.NewGrpcAdapter(rt.Engine, rt.Tracing, rt, rt.InstanceID))
	go srv.Start() //nolint:errcheck // stopped below
	defer srv.Stop()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sockPath); err == nil {
			return // the socket bound: the resolved sidecar actually serves
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("sidecar never bound its IPC socket")
}
